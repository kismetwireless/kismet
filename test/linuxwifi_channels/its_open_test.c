/* Tests for opening a source with its= (capture_linux_wifi/capture_linux_wifi.c):
 * the whole open callback on the loopback interface, with the netlink, interface
 * and pcap calls replaced through the linker by a simulated monitor mode radio.
 * Nothing is changed on the host.
 *
 *   make libkismetdatasource.a
 *   make -C capture_linux_wifi its_open_test && test/linuxwifi_channels/its_open_test
 */

#define main capture_linux_wifi_main
#include "../../capture_linux_wifi/capture_linux_wifi.c"
#undef main

static int failures = 0;

#define CHECK(c) do { \
    if (!(c)) { \
        printf("FAIL: %s (line %d): %s [msg: %s]\n", what, __LINE__, #c, msg); \
        failures++; \
    } \
} while (0)

/* The simulated radio */
static int sim_connect_fail, sim_10mhz, sim_tune_fail, sim_dump_fail;
static unsigned int sim_flags, sim_flags_5900;
static size_t sim_nfreqs;

/* What the helper did */
static unsigned int tuned_freq, tuned_width, num_tuned, num_up, num_plain_list;
static unsigned int num_filters, num_freq_checks, num_warnings, num_hwaddr;
static char warnings[STATUS_MAX * 2];

int __wrap_mac80211_connect(void **nl_sock, int *nl80211_id, char *errstr) {
    static int sock;

    if (sim_connect_fail) {
        snprintf(errstr, STATUS_MAX, "no nl80211");
        return -1;
    }

    *nl_sock = &sock;
    *nl80211_id = 1;
    return 0;
}

void __wrap_mac80211_disconnect(void *nl_sock) {
    (void) nl_sock;
}

int __wrap_mac80211_get_iftype_cache(int ifidx, void *nl_sock, int nl80211_id,
        uint32_t *iftype, char *errstr) {
    (void) ifidx;
    (void) nl_sock;
    (void) nl80211_id;
    (void) errstr;

    *iftype = NL80211_IFTYPE_MONITOR;
    return 1;
}

int __wrap_mac80211_get_freqs(const char *interface, struct mac80211_freq_info **ret_freqs,
        size_t *ret_nfreqs, int *ret_driver_10mhz, char *errstr) {
    size_t i;

    (void) interface;

    *ret_freqs = NULL;
    *ret_nfreqs = 0;
    *ret_driver_10mhz = sim_10mhz;

    if (sim_dump_fail) {
        snprintf(errstr, STATUS_MAX, "simulated netlink error");
        return -1;
    }

    if ((*ret_freqs = (struct mac80211_freq_info *) calloc(8, sizeof(**ret_freqs))) == NULL)
        return -1;

    /* 5180, then the ITS channels */
    for (i = 0; i < sim_nfreqs; i++) {
        (*ret_freqs)[i].freq = i == 0 ? 5180 : 5850 + 10 * i;
        if (i > 0)
            (*ret_freqs)[i].flags = (*ret_freqs)[i].freq == 5900 ? sim_flags_5900 : sim_flags;
    }
    *ret_nfreqs = sim_nfreqs;

    return 0;
}

int __wrap_mac80211_get_chanlist(const char *interface, unsigned int extended_flags, char *errstr,
        unsigned int default_ht20, unsigned int expand_ht20,
        char ***ret_chan_list, size_t *ret_num_chans) {
    (void) interface;
    (void) extended_flags;
    (void) errstr;
    (void) default_ht20;
    (void) expand_ht20;

    num_plain_list++;
    *ret_num_chans = 0;
    if ((*ret_chan_list = (char **) calloc(1, sizeof(char *))) == NULL ||
            ((*ret_chan_list)[0] = strdup("36")) == NULL)
        return -1;
    *ret_num_chans = 1;
    return 1;
}

int __wrap_mac80211_set_frequency_cache(int ifidx, void *nl_sock, int nl80211_id,
        unsigned int control_freq, unsigned int chan_width, unsigned int center_freq1,
        unsigned int center_freq2, char *errstr) {
    (void) ifidx;
    (void) nl_sock;
    (void) nl80211_id;
    (void) center_freq1;
    (void) center_freq2;

    num_tuned++;
    tuned_freq = control_freq;
    tuned_width = chan_width;

    if (sim_tune_fail) {
        snprintf(errstr, STATUS_MAX, "simulated tuning error");
        return -22;
    }

    return 0;
}

int __wrap_mac80211_set_channel_cache(int ifidx, void *nl_sock, int nl80211_id,
        int channel, unsigned int chmode, char *errstr) {
    (void) chmode;

    return __wrap_mac80211_set_frequency_cache(ifidx, nl_sock, nl80211_id, channel, 0, 0, 0, errstr);
}

/* The radio's channel, as nl80211 reports it: with a center frequency for every width */
int __wrap_mac80211_get_frequency_cache(int ifidx, void *nl_sock, int nl80211_id,
        unsigned int *control_freq, unsigned int *chan_type, unsigned int *chan_width,
        unsigned int *center_freq1, unsigned int *center_freq2, char *errstr) {
    (void) ifidx;
    (void) nl_sock;
    (void) nl80211_id;
    (void) chan_type;
    (void) center_freq2;
    (void) errstr;

    num_freq_checks++;
    *control_freq = tuned_freq;
    *chan_width = tuned_width;
    *center_freq1 = tuned_width == NL80211_CHAN_WIDTH_80 ? 5210 : tuned_freq;

    return 0;
}

int __wrap_pcap_setfilter(pcap_t *pd, struct bpf_program *prog) {
    (void) pd;
    (void) prog;

    num_filters++;
    return 0;
}

int __wrap_cf_send_warning(kis_capture_handler_t *caph, const char *warning) {
    (void) caph;

    num_warnings++;
    strncat(warnings, warning, sizeof(warnings) - strlen(warnings) - 1);
    return 1;
}

int __wrap_ifconfig_get_hwaddr(const char *in_dev, char *errstr, uint8_t *ret_hwaddr) {
    (void) in_dev;
    (void) errstr;

    memset(ret_hwaddr, 0, 6);
    ret_hwaddr[0] = 0x02;
    num_hwaddr++;
    return 0;
}

int __wrap_ifconfig_interface_up(const char *in_dev, char *errstr) {
    (void) in_dev;
    (void) errstr;

    num_up++;
    return 0;
}

pcap_t *__wrap_pcap_open_live(const char *device, int snaplen, int promisc, int to_ms, char *errbuf) {
    (void) device;
    (void) promisc;
    (void) to_ms;

    errbuf[0] = 0;
    return pcap_open_dead(DLT_IEEE802_11_RADIO, snaplen);
}

static void sim_reset(void) {
    sim_connect_fail = sim_tune_fail = sim_dump_fail = 0;
    sim_10mhz = 1;
    sim_flags = sim_flags_5900 = 0;
    sim_nfreqs = 8;
}

static const char *all_channels = "5860W10 5870W10 5880W10 5890W10 5900W10 5910W10 5920W10";

/* Open a definition, which starts with "lo:".  want_err NULL expects success, tuned to freq and width,
 * reporting chanset and the space separated channels; otherwise a failure with
 * a message holding want_err */
static void check_open(kis_capture_handler_t *caph, const char *what, const char *definition,
        const char *want_err, unsigned int freq, unsigned int width, const char *chanset,
        const char *channels) {
    local_wifi_t *lw = (local_wifi_t *) caph->userdata;
    char msg[STATUS_MAX] = "";
    char list[256] = "";
    /* With a uuid=: the checksum a derived one uses reads unaligned words */
    static const char *prefix = "lo:uuid=5A5A5A5A-0000-0000-0000-0000000000A1,";
    const size_t def_sz = strlen(prefix) + strlen(definition) + 1;
    char *def = (char *) malloc(def_sz);
    char *uuid = NULL;
    uint32_t dlt = 0;
    cf_params_interface_t *iface = NULL;
    cf_params_spectrum_t *spec = NULL;
    size_t i;
    int ret;

    if (def == NULL)
        return;
    snprintf(def, def_sz, "%s%s", prefix, definition + strlen("lo:"));

    tuned_freq = tuned_width = num_tuned = num_up = num_plain_list = 0;
    num_filters = num_warnings = num_hwaddr = 0;
    warnings[0] = 0;

    ret = open_callback(caph, 1, def, msg, &dlt, &uuid, &iface, &spec);

    if (want_err != NULL) {
        CHECK(ret < 0);
        CHECK(strstr(msg, want_err) != NULL);
        CHECK(lw->pd == NULL);
        /* Refused before the interface is brought up, except for the tuning itself */
        if (num_tuned == 0)
            CHECK(num_up == 0);
        CHECK(lw->lock_fd < 0);
    } else {
        CHECK(ret == 1);
        CHECK(num_tuned == (freq != 0 ? 1 : 0));
        CHECK(tuned_freq == freq);
        CHECK(tuned_width == width);
        CHECK(dlt == DLT_IEEE802_11_RADIO);

        if (chanset == NULL)
            CHECK(iface->chanset == NULL);
        else
            CHECK(iface->chanset != NULL && strcmp(iface->chanset, chanset) == 0);

        for (i = 0; i < iface->channels_len; i++) {
            if (i > 0)
                strncat(list, " ", sizeof(list) - strlen(list) - 1);
            strncat(list, iface->channels[i], sizeof(list) - strlen(list) - 1);
        }
        if (strcmp(list, channels) != 0) {
            printf("FAIL: %s: channels '%s', expected '%s'\n", what, list, channels);
            failures++;
        }
    }

    if (iface != NULL)
        cf_params_interface_free(iface);
    free(uuid);
    free(def);
}

/* A channel name as the server sends it when hopping or tuning */
static void check_translate(kis_capture_handler_t *caph, const char *name, unsigned int freq,
        unsigned int width, const char *back) {
    local_channel_t *chan = (local_channel_t *) chantranslate_callback(caph, name);
    char str[STATUS_MAX] = "";

    if (chan != NULL)
        local_channel_to_str(chan, str);

    if (chan == NULL || chan->control_freq != freq || chan->chan_width != width ||
            strcmp(str, back) != 0) {
        printf("FAIL: channel %s is %u width %u '%s', expected %u width %u '%s'\n", name,
                chan ? chan->control_freq : 0, chan ? chan->chan_width : 0, str, freq, width, back);
        failures++;
    }

    free(chan);
}

/* The packet filters and warnings of the last open */
static void check_filters(const char *what, unsigned int filters, unsigned int warned, const char *text) {
    if (num_filters != filters || num_warnings != warned || strstr(warnings, text) == NULL) {
        printf("FAIL: %s: %u filters, %u warnings '%s', expected %u and %u with '%s'\n", what,
                num_filters, num_warnings, warnings, filters, warned, text);
        failures++;
    }
}

static void check_refused(kis_capture_handler_t *caph, const char *name) {
    local_channel_t *chan = (local_channel_t *) chantranslate_callback(caph, name);

    if (chan != NULL) {
        printf("FAIL: channel %s is %u width %u type %u, expected none\n", name, chan->control_freq,
                chan->chan_width, chan->chan_type);
        failures++;
    }

    free(chan);
}

/* truncate_data= with its=: refused with nothing else logged, before the interface is looked at */
static void check_truncate_refused(kis_capture_handler_t *caph, const char *what, const char *definition) {
    check_open(caph, what, definition, "truncate_data= can't be used with its=eu", 0, 0, NULL, NULL);
    check_filters(what, 0, 0, "");

    if (num_hwaddr != 0) {
        printf("FAIL: %s: the interface was looked at before the refusal\n", what);
        failures++;
    }
}

/* How often a tuned channel is read back with statistics=true */
static void check_confirm(kis_capture_handler_t *caph, const char *name) {
    local_channel_t *chan = (local_channel_t *) chantranslate_callback(caph, name);
    char msg[STATUS_MAX] = "";

    num_freq_checks = 0;
    if (chan == NULL || chancontrol_callback(caph, 0, chan, msg) != 1 || num_freq_checks != 1) {
        printf("FAIL: channel %s read back %u times, expected once\n", name, num_freq_checks);
        failures++;
    }

    free(chan);
}

int main(void) {
    const unsigned int w10 = NL80211_CHAN_WIDTH_10;
    kis_capture_handler_t *caph = cf_handler_init("linuxwifi");
    local_wifi_t lw;

    if (caph == NULL) {
        printf("FAIL: cf_handler_init\n");
        return 1;
    }

    memset(&lw, 0, sizeof(lw));
    lw.lock_fd = -1;
    lw.use_mac80211_vif = lw.use_mac80211_channels = 1;
    lw.band_any = lw.band_2_4 = lw.band_5 = lw.band_6 = true;
    caph->userdata = &lw;

    sim_reset();

    /* Defaults and overrides */
    check_open(caph, "its=eu", "lo:its=eu", NULL, 5900, w10, "5900W10", all_channels);
    check_open(caph, "its=EU quoted", "lo:name=a,its=\"EU\"", NULL, 5900, w10, "5900W10", all_channels);
    check_open(caph, "hopping starts on the control channel", "lo:its=eu,channel_hop=true",
            NULL, 5900, w10, "5900W10", all_channels);
    check_open(caph, "channel number", "lo:its=eu,channel=176W10", NULL, 5880, w10, "5880W10", all_channels);
    check_open(caph, "channel 184 isn't 4.9GHz", "lo:its=eu,channel=184", NULL, 5920, w10,
            "5920W10", all_channels);
    check_open(caph, "channel frequency", "lo:channel=5910W10,its=eu", NULL, 5910, w10,
            "5910W10", all_channels);
    check_open(caph, "channel outside the region", "lo:its=eu,channel=36", NULL, 36, 0, "36", all_channels);
    check_open(caph, "channels list", "lo:its=eu,channels=\" 178W10, 180W10\"", NULL, 5890, w10,
            "5890W10", all_channels);
    check_open(caph, "one of channels", "lo:its=eu,channels=172", NULL, 5860, w10, "5860W10", all_channels);
    check_open(caph, "channel before channels", "lo:its=eu,channels=\"172,174\",channel=182", NULL,
            5910, w10, "5910W10", all_channels);
    check_open(caph, "band filter doesn't apply", "lo:its=eu,band24ghz=true", NULL, 5900, w10,
            "5900W10", all_channels);
    lw.band_any = true;

    check_translate(caph, "180W10", 5900, w10, "5900W10");
    check_translate(caph, "182W10", 5910, w10, "5910W10");
    check_translate(caph, "5920W10", 5920, w10, "5920W10");
    check_translate(caph, "180w10", 5900, w10, "5900W10");
    check_translate(caph, "36W5", 36, NL80211_CHAN_WIDTH_5, "36W5");

    /* A region channel is only ever 10MHz wide */
    check_refused(caph, "180W5");
    check_refused(caph, "182HT20");
    check_refused(caph, "5910HT20");
    check_refused(caph, "180HT40+");
    check_refused(caph, "180HT40-");
    check_refused(caph, "180VHT80");
    check_refused(caph, "180W6e");
    check_refused(caph, "180W10-5900");
    check_refused(caph, "180 182");
    check_open(caph, "channel= HT20", "lo:its=eu,channel=182HT20", "10 MHz wide", 0, 0, NULL, NULL);
    check_open(caph, "channel= HT40+", "lo:its=eu,channel=180HT40+", "10 MHz wide", 0, 0, NULL, NULL);
    check_open(caph, "channels= HT20", "lo:its=eu,channels=\"180,182HT20\"", "10 MHz wide", 0, 0, NULL, NULL);
    check_open(caph, "channels= with a space", "lo:its=eu,channels=\"172 174\"", "10 MHz wide",
            0, 0, NULL, NULL);

    /* Trimmed and split as the server does */
    check_open(caph, "channel= with a space", "lo:its=eu,channel=\"180 \"", NULL, 5900, w10,
            "5900W10", all_channels);
    check_open(caph, "channel= with blanks", "lo:its=eu,channel=\"\t 176W10\t\"", NULL, 5880, w10,
            "5880W10", all_channels);
    check_open(caph, "channel= with two", "lo:its=eu,channel=\"182,180\"", NULL, 5910, w10,
            "5910W10", all_channels);
    check_open(caph, "channel= blank", "lo:its=eu,channel=\" , \",channels=\" ,174\"", NULL, 5870, w10,
            "5870W10", all_channels);

    /* statistics=true reads the channel back until it is the one set */
    lw.verbose_statistics = 1;
    check_confirm(caph, "180W10");
    check_confirm(caph, "5180VHT80");
    lw.verbose_statistics = 0;

    /* ITS messages are data frames: filter_mgmt, which drops those, is ignored */
    check_open(caph, "filter_mgmt", "lo:its=eu,filter_mgmt=true", NULL, 5900, w10, "5900W10", all_channels);
    check_filters("filter_mgmt", 0, 1, "filter_mgmt=");
    check_open(caph, "filter_mgmt=false", "lo:its=eu,filter_mgmt=false", NULL, 5900, w10, "5900W10",
            all_channels);
    check_filters("filter_mgmt=false", 0, 0, "");

    /* truncate_data is there for privacy, so it's refused and not ignored */
    check_truncate_refused(caph, "truncate_data", "lo:its=eu,truncate_data=true");
    check_truncate_refused(caph, "truncate_data before its=", "lo:truncate_data=TRUE,its=eu,channels=\"180,36\"");
    check_truncate_refused(caph, "both filters", "lo:its=eu,filter_mgmt=true,truncate_data=true");
    lw.wardrive_filter = false;
    check_open(caph, "truncate_data=false", "lo:its=eu,truncate_data=false", NULL, 5900, w10, "5900W10",
            all_channels);
    check_filters("truncate_data=false", 0, 0, "");

    /* Only this definition's truncate_data= counts, not one of an earlier open */
    lw.data_filter = true;
    check_open(caph, "earlier truncate_data", "lo:its=eu", NULL, 5900, w10, "5900W10", all_channels);
    check_filters("earlier truncate_data", 0, 0, "");

    /* Without its= nothing changes, also on a handler that had it before */
    check_open(caph, "no its=", "lo:name=b", NULL, 0, 0, NULL, "36");
    if (num_plain_list != 1) {
        printf("FAIL: no its=: the normal channel list wasn't used\n");
        failures++;
    }
    check_open(caph, "no its=, channel", "lo:channel=184W10", NULL, 184, w10, "184W10", "36");
    check_translate(caph, "182W10", 182, w10, "182W10");
    check_translate(caph, "180", 180, 0, "180");
    check_translate(caph, "180W5", 180, NL80211_CHAN_WIDTH_5, "180W5");
    check_open(caph, "no its=, filter_mgmt", "lo:filter_mgmt=true", NULL, 0, 0, NULL, "36");
    check_filters("no its=, filter_mgmt", 1, 0, "");
    lw.wardrive_filter = false;
    check_open(caph, "no its=, truncate_data", "lo:truncate_data=true", NULL, 0, 0, NULL, "36");
    check_filters("no its=, truncate_data", 1, 0, "");
    lw.data_filter = false;

    /* Only the control channel and one more allowed */
    sim_nfreqs = 6;
    sim_flags = MAC80211_FREQ_DISABLED;
    check_open(caph, "one channel allowed", "lo:its=eu", NULL, 5900, w10, "5900W10", "5900W10");
    check_open(caph, "channel not allowed", "lo:its=eu,channel=176W10", "regulatory domain", 0, 0, NULL, NULL);
    sim_reset();

    /* Refused values */
    check_open(caph, "its=true", "lo:its=true", "available: its=eu", 0, 0, NULL, NULL);
    check_open(caph, "its=us", "lo:its=us,name=c", "available: its=eu", 0, 0, NULL, NULL);
    check_open(caph, "its= empty", "lo:its=,name=c", "available: its=eu", 0, 0, NULL, NULL);
    check_open(caph, "its= empty at the end", "lo:its=", "available: its=eu", 0, 0, NULL, NULL);
    check_open(caph, "bad channel", "lo:its=eu,channel=x", "channel= option", 0, 0, NULL, NULL);
    check_open(caph, "bad channels", "lo:its=eu,channels=\"x,180\"", "channels= option", 0, 0, NULL, NULL);

    /* What the radio is missing */
    sim_10mhz = 0;
    check_open(caph, "no 10MHz", "lo:its=eu", "10 MHz channels, which the interface's driver", 0, 0, NULL, NULL);
    sim_reset();

    sim_flags = sim_flags_5900 = MAC80211_FREQ_DISABLED;
    check_open(caph, "regulatory", "lo:its=eu", "5850-5925 MHz, which the regulatory domain", 0, 0, NULL, NULL);
    sim_flags = 0;
    check_open(caph, "regulatory, control channel", "lo:its=eu", "regulatory domain", 0, 0, NULL, NULL);
    check_open(caph, "regulatory, other channel", "lo:its=eu,channel=176", NULL, 5880, w10, "5880W10",
            "5860W10 5870W10 5880W10 5890W10 5910W10 5920W10");

    /* A hopping source starts on another channel instead */
    check_open(caph, "hop, control channel blocked", "lo:its=eu,channel_hop=true", NULL, 5860, w10,
            "5860W10", "5860W10 5870W10 5880W10 5890W10 5910W10 5920W10");
    check_open(caph, "hop list, first blocked", "lo:its=eu,channels=\"180,176W10,182\"", NULL, 5880, w10,
            "5880W10", "5860W10 5870W10 5880W10 5890W10 5910W10 5920W10");
    check_open(caph, "hop list, outside the region", "lo:its=eu,channels=\"180,36\"", NULL, 36, 0,
            "36", "5860W10 5870W10 5880W10 5890W10 5910W10 5920W10");
    check_open(caph, "hop list, all blocked", "lo:its=eu,channels=\"180,5900W10\"", "regulatory domain",
            0, 0, NULL, NULL);
    check_open(caph, "hop with channel=", "lo:its=eu,channel_hop=true,channel=180", "regulatory domain",
            0, 0, NULL, NULL);
    check_open(caph, "list without hopping", "lo:its=eu,channel_hop=false,channels=\"180,176\"",
            "regulatory domain", 0, 0, NULL, NULL);
    sim_flags = MAC80211_FREQ_DISABLED;
    check_open(caph, "hop, nothing allowed", "lo:its=eu,channel_hop=true", "regulatory domain", 0, 0, NULL, NULL);
    sim_reset();

    sim_nfreqs = 1;
    check_open(caph, "no 5.9GHz", "lo:its=eu", "5850-5925 MHz, which the interface's driver", 0, 0, NULL, NULL);
    sim_reset();

    sim_dump_fail = 1;
    check_open(caph, "dump fails", "lo:its=eu", "simulated netlink error", 0, 0, NULL, NULL);
    sim_reset();

    sim_tune_fail = 1;
    check_open(caph, "tuning fails", "lo:its=eu", "simulated tuning error", 0, 0, NULL, NULL);
    sim_reset();

#ifdef HAVE_LINUX_WIRELESS
    /* Last: the helper doesn't go back to mac80211 */
    sim_connect_fail = 1;
    check_open(caph, "wireless extensions", "lo:its=eu", "wireless extensions", 0, 0, NULL, NULL);
#endif

    if (lw.pd != NULL)
        pcap_close(lw.pd);
    free(lw.interface);
    free(lw.cap_interface);
    free(lw.base_phy);
    free(lw.name);
    caph->userdata = NULL;
    cf_handler_free(caph);
    free(caph);

    if (failures) {
        printf("%d failure(s)\n", failures);
        return 1;
    }

    printf("its open: all tests passed\n");
    return 0;
}
