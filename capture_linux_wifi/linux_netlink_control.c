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

#include "../config.h"

#if defined(HAVE_LIBNL20) || defined(HAVE_LIBNL30) || defined(HAVE_LIBNLTINY)
#define HAVE_LIBNL_NG
#endif

#ifdef SYS_LINUX

#ifdef HAVE_LINUX_NETLINK
#include <sys/types.h>
#include <asm/types.h>

#ifdef HAVE_LIBNLTINY
#define _GNU_SOURCE
#endif

#include <netlink/genl/genl.h>
#include <netlink/genl/family.h>
#include <netlink/genl/ctrl.h>
#include <netlink/msg.h>
#include <netlink/attr.h>

#include "nl80211.h"
#include <net/if.h>
#endif

#include <dirent.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>

#include "linux_chanlist.h"
#include "linux_netlink_control.h"
#include "../wifi_ht_channels.h"

// Libnl1->Libnl2 compatibility mode since the API changed, cribbed from 'iw'
#if defined(HAVE_LIBNL10)

#define nl_sock nl_handle

static inline struct nl_handle *nl_socket_alloc(void) {
	return nl_handle_alloc();
}

static inline void nl_socket_free(struct nl_sock *h) {
	nl_handle_destroy(h);
}

#endif

#ifdef HAVE_LINUX_NETLINK
static int nl80211_error_cb(struct sockaddr_nl *nla, struct nlmsgerr *err, void *arg) {
	int *ret = (int *) arg;
	*ret = err->error;
	return NL_STOP;
}

static int nl80211_finish_cb(struct nl_msg *msg, void *arg) {
	int *ret = (int *) arg;
	*ret = 0;
	return NL_SKIP;
}

static int nl80211_ack_cb(struct nl_msg *msg, void *arg) {
    int *ret = arg;
    *ret = 0;
    return NL_STOP;
}
#endif

unsigned int mac80211_chan_to_freq(unsigned int in_chan) {
    /* 802.11 channels to frequency; if it looks like a frequency, return as
     * pure frequency; derived from iwconfig */

    if (in_chan > 250)
        return in_chan;

    if (in_chan == 14)
        return 2484;
    else if (in_chan < 14)
        return 2407 + in_chan * 5;
    else if (in_chan >= 182 && in_chan <= 196)
        return 4000 + in_chan * 5;
    else
        return 5000 + in_chan * 5;

    return in_chan;
}

unsigned int mac80211_freq_to_chan(unsigned int in_freq) {
    if (in_freq < 250)
        return in_freq;

    /* No channel number below 2.4GHz, as in iw; the unsigned 2.4GHz formula
     * below would wrap */
    if (in_freq < 2412)
        return 0;

    /* revamped from iw */
    if (in_freq == 2484)
        return 14;

    if (in_freq < 2484)
        return (in_freq - 2407) / 5;

    /* 4.9GHz public safety channels, as in the kernel */
    if (in_freq >= 4910 && in_freq <= 4980)
        return (in_freq - 4000) / 5;

    if (in_freq >= 5000 && in_freq < 5925)
        return in_freq / 5 - 1000;

    /* 6GHz channel 2 sits below channel 1 */
    if (in_freq == 5935)
        return 2;

    if (in_freq >= 5955 && in_freq < 7200)
        return (in_freq - 5950) / 5;

    /* 60GHz (DMG) channels are numbered from 1 again, as in the kernel */
    if (in_freq >= 58320 && in_freq <= 70200)
        return (in_freq - 56160) / 2160;

    return 0;
}

int mac80211_connect(void **nl_sock, int *nl80211_id, char *errstr) {
#ifndef HAVE_LINUX_NETLINK
    snprintf(errstr, STATUS_MAX,
            "cannot connect to netlink; not compiled with netlink "
            "support.  Check the output of ./configure for more information");
    return -1;
#else

    *nl_sock = nl_socket_alloc();
    if (*nl_sock == NULL) {
        snprintf(errstr, STATUS_MAX, 
                "unable to connect to netlink: could not allocate netlink socket");
        return -1;
    }

    if (genl_connect(*nl_sock)) {
        snprintf(errstr, STATUS_MAX, 
                "unable to connect to netlink: could not connect to generic netlink");
        nl_socket_free(*nl_sock);
        *nl_sock = NULL;
        return -1;
    }

    *nl80211_id = genl_ctrl_resolve(*nl_sock, "nl80211");
    if (*nl80211_id < 0) {
        snprintf(errstr, STATUS_MAX, 
                "unable to connect to netlink: could not resolve nl80211");
        nl_socket_free(*nl_sock);
        *nl_sock = NULL;
        return -1;
    }

    return 0;
#endif
}

void mac80211_disconnect(void *nl_sock) {
#ifdef HAVE_LINUX_NETLINK
    if (nl_sock != NULL)
        nl_socket_free(nl_sock);
#endif
}

int mac80211_create_monitor_vif(const char *interface, const char *newinterface, 
        unsigned int *in_flags, unsigned int flags_sz, char *errstr) {
#ifndef HAVE_LINUX_NETLINK
    snprintf(errstr, STATUS_MAX, "Kismet was not compiled with netlink/mac80211 "
            "support, check the output of ./configure for why");
    return -1;
#else
    void *nl_sock;
    int nl80211_id;

    struct nl_msg *msg;
    struct nl_msg *flags = NULL;

    unsigned int x;

    char *basephy1 = NULL, *basephy2 = NULL;

    if (if_nametoindex(newinterface) > 0) {
	snprintf(errstr, STATUS_MAX,
		"unable to create monitor vif %s:%s, new vif already exists",
		interface, newinterface);
        return 1;
    }

    nl_sock = nl_socket_alloc();
    if (!nl_sock) {
        snprintf(errstr, STATUS_MAX, 
                "unable to create monitor vif %s:%s, unable to allocate netlink socket",
                interface, newinterface);
        return -1;
    }

    if (genl_connect(nl_sock)) {
        snprintf(errstr, STATUS_MAX, 
                "unable to create monitor vif %s:%s, unable to connect generic netlink",
                interface, newinterface);
        nl_socket_free(nl_sock);
        return -1;
    }

    nl80211_id = genl_ctrl_resolve(nl_sock, "nl80211");
    if (nl80211_id < 0) {
        snprintf(errstr, STATUS_MAX, 
                "unable to create monitor vif %s:%s, unable to resolve nl80211",
                interface, newinterface);
        nl_socket_free(nl_sock);
        return -1;
    }

    if ((msg = nlmsg_alloc()) == NULL) {
        snprintf(errstr, STATUS_MAX, 
                "unable to create monitor vif %s:%s, unable to allocate nl80211 "
                "message", interface, newinterface);
        nl_socket_free(nl_sock);
        return -1;
    }

    if (flags_sz > 0) {
        if ((flags = nlmsg_alloc()) == NULL) {
            snprintf(errstr, STATUS_MAX, 
                    "unable to create monitor vif %s:%s, unable to allocate nl80211 flags",
                    interface, newinterface);
            nl_socket_free(nl_sock);
            return -1;
        }
    }

    genlmsg_put(msg, 0, 0, nl80211_id, 0, 0, NL80211_CMD_NEW_INTERFACE, 0);
    NLA_PUT_U32(msg, NL80211_ATTR_IFINDEX, if_nametoindex(interface));
    NLA_PUT_STRING(msg, NL80211_ATTR_IFNAME, newinterface);
    NLA_PUT_U32(msg, NL80211_ATTR_IFTYPE, NL80211_IFTYPE_MONITOR);

    if (flags_sz > 0) {
        for (x = 0; x < flags_sz; x++) {
            NLA_PUT_FLAG(flags, in_flags[x]);
        }

        nla_put_nested(msg, NL80211_ATTR_MNTR_FLAGS, flags);
    }

    if (nl_send_auto_complete(nl_sock, msg) < 0 || nl_wait_for_ack(nl_sock) < 0) {
nla_put_failure:
        snprintf(errstr, STATUS_MAX, "failed to create monitor interface %s:%s",
                interface, newinterface);
        nl_socket_free(nl_sock);
        nlmsg_free(msg);

        if (flags != NULL)
            nlmsg_free(flags);
        return -1;
    }

    nl_socket_free(nl_sock);
    nlmsg_free(msg);

    if (flags != NULL)
        nlmsg_free(flags);

    if (if_nametoindex(newinterface) <= 0) {
        snprintf(errstr, STATUS_MAX, 
                "creating a monitor interface for %s:%s seemed to work, but couldn't "
                "find that interface after creation.", interface, newinterface);
        return -1;
    }

    basephy1 = mac80211_find_parent(interface);
    basephy2 = mac80211_find_parent(newinterface);

    if (basephy1 != NULL && basephy2 != NULL && strcmp(basephy1, basephy2) == 0) {
        free(basephy1);
        free(basephy2);
        return 0;
    } else {
        snprintf(errstr, STATUS_MAX,
                "creating a monitor interface for %s:%s seemed to work, but after "
                "creation, found %s:%s and %s:%s.", interface, newinterface,
                basephy1, interface, basephy2, newinterface);
        free(basephy1);
        free(basephy2);
        return -1;
    }

    return 0;
#endif
}

int mac80211_set_monitor_interface(const char *interface, unsigned int *in_flags,
        unsigned int flags_sz, char *errstr) {
#ifndef HAVE_LINUX_NETLINK
    snprintf(errstr, STATUS_MAX, "Kismet was not compiled with netlink/mac80211 "
            "support, check the output of ./configure for why");
    return -1;
#else

    void *nl_sock;
    int nl80211_id;

    struct nl_msg *msg;
    struct nl_msg *flags = NULL;

    unsigned int x;

    nl_sock = nl_socket_alloc();
    if (!nl_sock) {
        snprintf(errstr, STATUS_MAX, 
                "unable to set monitor on %s, unable to allocate netlink socket", interface);
        return -1;
    }

    if (genl_connect(nl_sock)) {
        snprintf(errstr, STATUS_MAX, 
                "unable to set monitor on %s, unable to connect generic netlink", interface);
        nl_socket_free(nl_sock);
        return -1;
    }

    nl80211_id = genl_ctrl_resolve(nl_sock, "nl80211");
    if (nl80211_id < 0) {
        snprintf(errstr, STATUS_MAX, 
                "unable to set monitor on %s, unable to resolve nl80211", interface);
        nl_socket_free(nl_sock);
        return -1;
    }

    if ((msg = nlmsg_alloc()) == NULL) {
        snprintf(errstr, STATUS_MAX, 
                "unable to set monitor on %s, unable to allocate nl80211 message", interface);
        nl_socket_free(nl_sock);
        return -1;
    }

    if (flags_sz > 0) {
        if ((flags = nlmsg_alloc()) == NULL) {
            snprintf(errstr, STATUS_MAX, 
                    "unable to set monitor on %s, unable to allocate nl80211 flags", interface);
            nl_socket_free(nl_sock);
            return -1;
        }
    }

    genlmsg_put(msg, 0, 0, nl80211_id, 0, 0, NL80211_CMD_SET_INTERFACE, 0);
    NLA_PUT_U32(msg, NL80211_ATTR_IFINDEX, if_nametoindex(interface));
    NLA_PUT_U32(msg, NL80211_ATTR_IFTYPE, NL80211_IFTYPE_MONITOR);

    if (flags_sz > 0) {
        for (x = 0; x < flags_sz; x++) {
            NLA_PUT_FLAG(flags, in_flags[x]);
        }

        nla_put_nested(msg, NL80211_ATTR_MNTR_FLAGS, flags);
    }

    if (nl_send_auto_complete(nl_sock, msg) < 0 || nl_wait_for_ack(nl_sock) < 0) {
nla_put_failure:
        snprintf(errstr, STATUS_MAX, "failed to set monitor on %s", interface);
        nl_socket_free(nl_sock);
        nlmsg_free(msg);

        if (flags != NULL)
            nlmsg_free(flags);
        return -1;
    }

    nl_socket_free(nl_sock);
    nlmsg_free(msg);

    if (flags != NULL)
        nlmsg_free(flags);

    return 0;
#endif
}

int mac80211_set_channel_cache(int ifindex, void *nl_sock,
        int nl80211_id, int channel, unsigned int chmode, char *errstr) {
#ifndef HAVE_LINUX_NETLINK
    snprintf(errstr, STATUS_MAX, "Kismet was not compiled with netlink/mac80211 "
            "support, check the output of ./configure for why");
    return -1;
#else
    struct nl_msg *msg;
    int ret = 0;

    if (chmode >= 4) {
        snprintf(errstr, STATUS_MAX, "unable to set channel: invalid channel mode");
        return -1;
    }

    if ((msg = nlmsg_alloc()) == NULL) {
        snprintf(errstr, STATUS_MAX, 
                "unable to set channel: unable to allocate mac80211 control message.");
        return -1;
    }

    genlmsg_put(msg, 0, 0, nl80211_id, 0, 0, NL80211_CMD_SET_WIPHY, 0);
    NLA_PUT_U32(msg, NL80211_ATTR_IFINDEX, ifindex);
    NLA_PUT_U32(msg, NL80211_ATTR_WIPHY_FREQ, mac80211_chan_to_freq(channel));
    NLA_PUT_U32(msg, NL80211_ATTR_WIPHY_CHANNEL_TYPE, chmode);

    if ((ret = nl_send_auto_complete(nl_sock, msg)) >= 0) {
        if ((ret = nl_wait_for_ack(nl_sock)) < 0) 
            goto nla_put_failure;
    }

    nlmsg_free(msg);

    return 0;

nla_put_failure:
    snprintf(errstr, STATUS_MAX, 
            "unable to set channel %u/%u mode %u "
            "("
            "SET_WIPHY id %d index %u "
            "WIFI_FREQ %u "
            "CHANNEL_TYPE %d"
            ") error %d",
            channel, mac80211_chan_to_freq(channel), chmode, 
            nl80211_id, ifindex, 
            mac80211_chan_to_freq(channel), 
            chmode, 
            ret);
    nlmsg_free(msg);
    return ret;
#endif
}

int mac80211_set_frequency_cache(int ifindex, void *nl_sock, int nl80211_id, 
        unsigned int control_freq, unsigned int chan_width, 
        unsigned int center_freq1, unsigned int center_freq2,
        char *errstr) {
#ifndef HAVE_LINUX_NETLINK
	snprintf(errstr, STATUS_MAX, "Kismet was not compiled with netlink/mac80211 "
			 "support, check the output of ./configure for why");
    return -1;
#else
    struct nl_msg *msg;
    int ret = 0;
    int chan_type = 0;

    if ((msg = nlmsg_alloc()) == NULL) {
        snprintf(errstr, STATUS_MAX, 
                "unable to set channel/frequency: unable to allocate "
                "mac80211 control message.");
        return -1;
    }

    genlmsg_put(msg, 0, 0, nl80211_id, 0, 0, NL80211_CMD_SET_WIPHY, 0);
    NLA_PUT_U32(msg, NL80211_ATTR_IFINDEX, ifindex);
    NLA_PUT_U32(msg, NL80211_ATTR_WIPHY_FREQ, 
            mac80211_chan_to_freq(control_freq));
    NLA_PUT_U32(msg, NL80211_ATTR_CHANNEL_WIDTH, chan_width);

    switch (chan_width) {
        case NL80211_CHAN_WIDTH_20_NOHT:
            chan_type = NL80211_CHAN_NO_HT;
            NLA_PUT_U32(msg, NL80211_ATTR_WIPHY_CHANNEL_TYPE, NL80211_CHAN_NO_HT);
            break;
        case NL80211_CHAN_WIDTH_20:
            chan_type = NL80211_CHAN_HT20;
            NLA_PUT_U32(msg, NL80211_ATTR_WIPHY_CHANNEL_TYPE, NL80211_CHAN_HT20);
            break;
        case NL80211_CHAN_WIDTH_40:
            if (control_freq > center_freq1) {
                chan_type = NL80211_CHAN_HT40MINUS;
                NLA_PUT_U32(msg, NL80211_ATTR_WIPHY_CHANNEL_TYPE, NL80211_CHAN_HT40MINUS);
            } else {
                chan_type = NL80211_CHAN_HT40PLUS;
                NLA_PUT_U32(msg, NL80211_ATTR_WIPHY_CHANNEL_TYPE, NL80211_CHAN_HT40PLUS);
            }
            break;
        default:
            chan_type = -1;
            break;
    }

    if (center_freq1 != 0) {
        NLA_PUT_U32(msg, NL80211_ATTR_CENTER_FREQ1, mac80211_chan_to_freq(center_freq1));
    }

    if ((ret = nl_send_auto_complete(nl_sock, msg)) >= 0) {
        if ((ret = nl_wait_for_ack(nl_sock)) < 0) 
            goto nla_put_failure;
    }

    nlmsg_free(msg);

    return 0;

nla_put_failure:
    snprintf(errstr, STATUS_MAX, 
            "unable to set frequency %u width %u center %u "
            "("
            "SET_WIPHY id %d index %u "
            "WIFI_FREQ %u "
            "CHAN_WIDTH %u "
            "CHANNEL_TYPE %d "
            "CENTER_FREQ1 %u "
            "), error %d",
            control_freq, chan_width, center_freq1, 
            nl80211_id, ifindex,
            mac80211_chan_to_freq(control_freq),
            chan_width,
            chan_type,
            mac80211_chan_to_freq(center_freq1),
            ret);
	nlmsg_free(msg);
	return ret;
#endif
}

#ifdef HAVE_LINUX_NETLINK
/* Filled in by the freqget callback */
struct nl80211_freq_cb_data {
    unsigned int *control_freq;
    unsigned int *chan_width;
    unsigned int *chan_type;
    unsigned int *center_freq1;
    unsigned int *center_freq2;
    char *errstr;
};

static int nl80211_freqget_cb(struct nl_msg *msg, void *arg) {
    struct genlmsghdr *gnlh = nlmsg_data(nlmsg_hdr(msg));
    struct nlattr *tb_msg[NL80211_ATTR_MAX + 1];
    struct nl80211_freq_cb_data *cb = (struct nl80211_freq_cb_data *) arg;

    nla_parse(tb_msg, NL80211_ATTR_MAX, genlmsg_attrdata(gnlh, 0),
		  genlmsg_attrlen(gnlh, 0), NULL);

    if (tb_msg[NL80211_ATTR_WIPHY_FREQ]) {
        uint32_t freq = nla_get_u32(tb_msg[NL80211_ATTR_WIPHY_FREQ]);

        *(cb->control_freq) = freq;

        if (tb_msg[NL80211_ATTR_CHANNEL_WIDTH]) {
            *(cb->chan_width) = nla_get_u32(tb_msg[NL80211_ATTR_CHANNEL_WIDTH]);

            if (tb_msg[NL80211_ATTR_CENTER_FREQ1])
                *(cb->center_freq1) = nla_get_u32(tb_msg[NL80211_ATTR_CENTER_FREQ1]);

            if (tb_msg[NL80211_ATTR_CENTER_FREQ2])
                *(cb->center_freq2) = nla_get_u32(tb_msg[NL80211_ATTR_CENTER_FREQ2]);

        } else if (tb_msg[NL80211_ATTR_WIPHY_CHANNEL_TYPE]) {
            *(cb->chan_type) = nla_get_u32(tb_msg[NL80211_ATTR_WIPHY_CHANNEL_TYPE]);
        }
    }

    return 0;
}

#endif

int mac80211_get_frequency_cache(int ifidx, void *nl_sock, int nl80211_id,
        unsigned int *control_freq, unsigned int *chan_type, 
        unsigned int *chan_width, unsigned int *center_freq1,
        unsigned int *center_freq2, char *errstr) {
#ifndef HAVE_LINUX_NETLINK
	snprintf(errstr, STATUS_MAX, "Kismet was not compiled with netlink/mac80211 "
			 "support, check the output of ./configure for why");
    return -1;
#else
    struct nl80211_freq_cb_data cb_data;
    struct nl_msg *msg;
    struct nl_cb *cb;
    int err = 1;

    cb_data.control_freq = control_freq;
    cb_data.chan_type = chan_type;
    cb_data.chan_width = chan_width;
    cb_data.center_freq1 = center_freq1;
    cb_data.center_freq2 = center_freq2;
    cb_data.errstr = errstr;

    if ((msg = nlmsg_alloc()) == NULL) {
        snprintf(errstr, STATUS_MAX, 
                "unable to get frequency: unable to allocate mac80211 control message.");
        return -1;
    }

    cb = nl_cb_alloc(NL_CB_DEFAULT);

    err = 1;

    nl_cb_set(cb, NL_CB_VALID, NL_CB_CUSTOM, nl80211_freqget_cb, &cb_data);
	nl_cb_set(cb, NL_CB_ACK, NL_CB_CUSTOM, nl80211_ack_cb, &err);
    nl_cb_set(cb, NL_CB_FINISH, NL_CB_CUSTOM, nl80211_finish_cb, &err);
    nl_cb_err(cb, NL_CB_CUSTOM, nl80211_error_cb, &err);

    genlmsg_put(msg, 0, 0, nl80211_id, 0, 0, NL80211_CMD_GET_INTERFACE, 0);
    NLA_PUT_U32(msg, NL80211_ATTR_IFINDEX, ifidx);

    if (nl_send_auto_complete((struct nl_sock *) nl_sock, msg) < 0) {
nla_put_failure:
        snprintf(errstr, STATUS_MAX, 
                "getting frequency failed: failed to write netlink command");
        nlmsg_free(msg);
        nl_cb_put(cb);
        return -1;
    }

    /* a socket error that fires no callback would leave err set forever */
    while (err > 0) {
        int r = nl_recvmsgs((struct nl_sock *) nl_sock, cb);
        if (r < 0 && err > 0)
            err = r;
    }

    nl_cb_put(cb);
    nlmsg_free(msg);

    if (err < 0)
        return err;

    return 1;
#endif
}

#ifdef HAVE_LINUX_NETLINK
static int nl80211_iftype_cb(struct nl_msg *msg, void *arg) {
    struct genlmsghdr *gnlh = nlmsg_data(nlmsg_hdr(msg));
    struct nlattr *tb_msg[NL80211_ATTR_MAX + 1];

    nla_parse(tb_msg, NL80211_ATTR_MAX, genlmsg_attrdata(gnlh, 0), genlmsg_attrlen(gnlh, 0), NULL);

    if (tb_msg[NL80211_ATTR_IFTYPE]) {
        *((uint32_t *) arg) = nla_get_u32(tb_msg[NL80211_ATTR_IFTYPE]);
    } else {
        *((uint32_t *) arg) = 0;
    }

    return 0;
}

#endif


int mac80211_get_iftype_cache(int ifidx, void *nl_sock, int nl80211_id, uint32_t *iftype, char *errstr) {
#ifndef HAVE_LINUX_NETLINK
    snprintf(errstr, STATUS_MAX, "Kismet was not compiled with netlink/mac80211 "
            "support, check the output of ./configure for why.");
    return -1;
#else
    struct nl_msg *msg;
    struct nl_cb *cb;
    int err = 1;

    if ((msg = nlmsg_alloc()) == NULL) {
        snprintf(errstr, STATUS_MAX, 
                "unable to get interface type: unable to allocate mac80211 control message.");
        return -1;
    }

    cb = nl_cb_alloc(NL_CB_DEFAULT);

    err = 1;

    nl_cb_set(cb, NL_CB_VALID, NL_CB_CUSTOM, nl80211_iftype_cb, iftype);
	nl_cb_set(cb, NL_CB_ACK, NL_CB_CUSTOM, nl80211_ack_cb, &err);
    nl_cb_set(cb, NL_CB_FINISH, NL_CB_CUSTOM, nl80211_finish_cb, &err);
    nl_cb_err(cb, NL_CB_CUSTOM, nl80211_error_cb, &err);

    genlmsg_put(msg, 0, 0, nl80211_id, 0, 0, NL80211_CMD_GET_INTERFACE, 0);
    NLA_PUT_U32(msg, NL80211_ATTR_IFINDEX, ifidx);

    if (nl_send_auto_complete((struct nl_sock *) nl_sock, msg) < 0) {
nla_put_failure:
        snprintf(errstr, STATUS_MAX, 
                "getting interface type failed: failed to write netlink command");
        nlmsg_free(msg);
        nl_cb_put(cb);
        return -1;
    }

    while (err > 0) {
        int r = nl_recvmsgs((struct nl_sock *) nl_sock, cb);
        if (r < 0 && err > 0)
            err = r;
    }

    nl_cb_put(cb);
    nlmsg_free(msg);

    if (err < 0)
        return err;

    return 1;
#endif
}


/* The enabled frequencies of the phy, collected over the whole dump: the
 * partner channels of an HT40 or VHT channel can arrive in a later split
 * message */
struct nl80211_channel_block {
	char *phyname;

    struct mac80211_freq_info *freqs;
    size_t nfreqs;
    size_t freqs_sz;
    int oom;

    /* Collect disabled frequencies too, flagged MAC80211_FREQ_DISABLED */
    int keep_disabled;

    /* The driver supports 10MHz channels */
    int driver_10mhz;

    /* Dump state, all zero for a new dump.  A split dump names the phy in
     * every message and sends a band's capabilities once, ahead of its
     * frequencies, as MAC80211_BAND_* in band_caps */
    int in_proper_phy;
    int have_band;
    int band;
    unsigned int band_caps;
};


#ifdef HAVE_LINUX_NETLINK
static int nl80211_freqlist_add(struct nl80211_channel_block *chanb, const struct mac80211_freq_info *fi) {
    struct mac80211_freq_info *nf;
    size_t nsz;

    if (chanb->nfreqs >= MAC80211_MAX_FREQS)
        return 0;

    if (chanb->nfreqs == chanb->freqs_sz) {
        nsz = chanb->freqs_sz ? chanb->freqs_sz * 2 : 64;
        if (nsz > MAC80211_MAX_FREQS)
            nsz = MAC80211_MAX_FREQS;

        nf = (struct mac80211_freq_info *) realloc(chanb->freqs, nsz * sizeof(*nf));
        if (nf == NULL) {
            chanb->oom = 1;
            return -1;
        }

        chanb->freqs = nf;
        chanb->freqs_sz = nsz;
    }

    chanb->freqs[chanb->nfreqs++] = *fi;
    return 0;
}

static int nl80211_freqlist_cb(struct nl_msg *msg, void *arg) {
    struct nlattr *tb_msg[NL80211_ATTR_MAX + 1];
    struct genlmsghdr *gnlh = (struct genlmsghdr *) nlmsg_data(nlmsg_hdr(msg));
    struct nlattr *tb_band[NL80211_BAND_ATTR_MAX + 1];
    struct nlattr *tb_freq[NL80211_FREQUENCY_ATTR_MAX + 1];
    struct nlattr *nl_band, *nl_freq;
    int rem_band, rem_freq;
    uint32_t freq;
    struct nl80211_channel_block *chanb = (struct nl80211_channel_block *) arg;
    struct mac80211_freq_info fi;

    nla_parse(tb_msg, NL80211_ATTR_MAX, genlmsg_attrdata(gnlh, 0),
            genlmsg_attrlen(gnlh, 0), NULL);

    if (tb_msg[NL80211_ATTR_WIPHY_NAME]) {
        if (strcmp(nla_get_string(tb_msg[NL80211_ATTR_WIPHY_NAME]), chanb->phyname) != 0) {
            chanb->in_proper_phy = 0;
            return NL_SKIP;
        } else {
            chanb->in_proper_phy = 1;
        }
    }

    if (!chanb->in_proper_phy || chanb->oom) {
        /* fprintf(stderr, "DEBUG - message not for our phy, skipping\n"); */
        return NL_SKIP;
    }

    if (tb_msg[NL80211_ATTR_SUPPORT_10_MHZ])
        chanb->driver_10mhz = 1;

    if (tb_msg[NL80211_ATTR_WIPHY_BANDS]) {
        /* fprintf(stderr, "DEBUG - processing bands\n"); */

        nla_for_each_nested(nl_band, tb_msg[NL80211_ATTR_WIPHY_BANDS], rem_band) {
            /*fprintf(stderr, "DEBUG - band %u\n", nl_band->nla_type + 1);*/

            nla_parse(tb_band, NL80211_BAND_ATTR_MAX, nla_data(nl_band),
                    nla_len(nl_band), NULL);

            if (!chanb->have_band || nl_band->nla_type != chanb->band) {
                /* fprintf(stderr, "DEBUG - new band %u\n", nl_band->nla_type + 1); */
                chanb->have_band = 1;
                chanb->band = nl_band->nla_type;

                chanb->band_caps = 0;


                /* If we have a HT capability field, examine it for HT40 */
                if (tb_band[NL80211_BAND_ATTR_HT_CAPA]) {
                    /* fprintf(stderr, "debug - HT\n"); */

                    __u16 cap = nla_get_u16(tb_band[NL80211_BAND_ATTR_HT_CAPA]);

                    /* bit 1 is the HT40 bit */
                    if (cap & (1 << 1))
                        chanb->band_caps |= MAC80211_BAND_HT40;
                }

                /* If we have a VHT field, we can assume we have HT80 and then we need
                 * to examine ht160.  
                 * TODO: figure out 160 80+80; do all devices that support 80+80 support
                 * 160?  For now we assume they do...
                 */
                if (tb_band[NL80211_BAND_ATTR_VHT_CAPA]) {
                    /* fprintf(stderr, "debug - HT80\n"); */

                    chanb->band_caps |= MAC80211_BAND_HT80;

                    __u16 cap = nla_get_u32(tb_band[NL80211_BAND_ATTR_VHT_CAPA]);

                    if (((cap >> 2) & 3) == 1) {
                        chanb->band_caps |= MAC80211_BAND_HT160;
                    } else if (((cap >> 2) & 3) == 2) {
                        /* fprintf(stderr, "debug - your device supports 160(80+80) mode\n"); */
                        chanb->band_caps |= MAC80211_BAND_HT160;
                    }
                }

            }

            if (tb_band[NL80211_BAND_ATTR_FREQS]) {
                /*fprintf(stderr, "DEBUG - freqs\n");*/

                nla_for_each_nested(nl_freq, tb_band[NL80211_BAND_ATTR_FREQS], rem_freq) {
                    nla_parse(tb_freq, NL80211_FREQUENCY_ATTR_MAX, nla_data(nl_freq),
                            nla_len(nl_freq), NULL);

                    if (!tb_freq[NL80211_FREQUENCY_ATTR_FREQ]) {
                        /* fprintf(stderr, "DEBUG - no tb_freq\n"); */
                        continue;
                    }

                    /* We've got at least one actual frequency */
                    freq = nla_get_u32(tb_freq[NL80211_FREQUENCY_ATTR_FREQ]);

                    /* fprintf(stderr, "DEBUG - freq %u\n", freq);  */

                    /* Don't list disabled channels */
                    if (tb_freq[NL80211_FREQUENCY_ATTR_DISABLED] && !chanb->keep_disabled) {
                        /* fprintf(stderr, "DEBUG - freq %u disabled\n", freq);  */
                        continue;
                    }

                    /* Such as the S1G band around 900MHz, which we can't tune by channel */
                    if (mac80211_freq_to_chan(freq) == 0)
                        continue;

                    memset(&fi, 0, sizeof(fi));
                    fi.freq = freq;
                    fi.chan = mac80211_freq_to_chan(freq);

                    if (tb_freq[NL80211_FREQUENCY_ATTR_NO_HT40_MINUS])
                        fi.flags |= MAC80211_FREQ_NO_HT40MINUS;
                    if (tb_freq[NL80211_FREQUENCY_ATTR_NO_HT40_PLUS])
                        fi.flags |= MAC80211_FREQ_NO_HT40PLUS;
                    if (tb_freq[NL80211_FREQUENCY_ATTR_NO_80MHZ])
                        fi.flags |= MAC80211_FREQ_NO_80MHZ;
                    if (tb_freq[NL80211_FREQUENCY_ATTR_NO_160MHZ])
                        fi.flags |= MAC80211_FREQ_NO_160MHZ;
                    if (tb_freq[NL80211_FREQUENCY_ATTR_NO_10MHZ])
                        fi.flags |= MAC80211_FREQ_NO_10MHZ;
                    if (tb_freq[NL80211_FREQUENCY_ATTR_DISABLED])
                        fi.flags |= MAC80211_FREQ_DISABLED;

                    fi.band_caps = chanb->band_caps;

                    /* Out of memory; let the dump drain and fail after it */
                    if (nl80211_freqlist_add(chanb, &fi) < 0)
                        return NL_SKIP;
                }
            }
        }
    }

    return NL_SKIP;
}

/* Dump the phy of an interface into a zeroed cblock.  Returns 0, with
 * cblock->freqs for the caller to free, or a negative error with nothing to
 * free and errstr filled. */
static int nl80211_dump_freqs(const char *interface, struct nl80211_channel_block *cblock,
        char *errstr) {
    void *nl_sock;
    int nl80211_id;

    struct nl_cb *cb;
    int err;
    struct nl_msg *msg;

    cblock->phyname = mac80211_find_parent(interface);
    if (cblock->phyname == NULL || strlen(cblock->phyname) == 0) {
        if (if_nametoindex(interface) <= 0) {
            snprintf(errstr, STATUS_MAX, 
                    "failed to get channels from interface '%s': interface does "
                    "not exist.", interface);
            free(cblock->phyname);
            return -1;
        } 

        snprintf(errstr, STATUS_MAX, 
                "failed to find parent phy interface for interface '%s': interface "
                "may not be a mac80211 wifi device?", interface);
        free(cblock->phyname);
        return -1;
    }

    nl_sock = nl_socket_alloc();
    if (!nl_sock) {
        snprintf(errstr, STATUS_MAX, "FATAL: Failed to allocate netlink socket");
        free(cblock->phyname);
        return -1;
    }

    if (genl_connect(nl_sock)) {
        snprintf(errstr, STATUS_MAX, "FATAL: Failed to connect to generic netlink");
        nl_socket_free(nl_sock);
        free(cblock->phyname);
        return -1;
    }

    nl80211_id = genl_ctrl_resolve(nl_sock, "nl80211");
    if (nl80211_id < 0) {
        snprintf(errstr, STATUS_MAX, "FATAL: Failed to resolve nl80211");
        nl_socket_free(nl_sock);
        free(cblock->phyname);
        return -1;
    }

    msg = nlmsg_alloc();

    cb = nl_cb_alloc(NL_CB_DEFAULT);

    err = 1;

    nl_cb_set(cb, NL_CB_VALID, NL_CB_CUSTOM, nl80211_freqlist_cb, cblock);
	nl_cb_set(cb, NL_CB_ACK, NL_CB_CUSTOM, nl80211_ack_cb, &err);
    nl_cb_set(cb, NL_CB_FINISH, NL_CB_CUSTOM, nl80211_finish_cb, &err);
    nl_cb_err(cb, NL_CB_CUSTOM, nl80211_error_cb, &err);
    
    genlmsg_put(msg, 0, 0, nl80211_id, 0, NLM_F_DUMP, NL80211_CMD_GET_WIPHY, 0);

    nla_put_flag(msg, NL80211_ATTR_SPLIT_WIPHY_DUMP);
    nlmsg_hdr(msg)->nlmsg_flags |= NLM_F_DUMP;

    if (nl_send_auto_complete((struct nl_sock *) nl_sock, msg) < 0) {
        snprintf(errstr, STATUS_MAX, 
                "failed to fetch channels from interface '%s': failed to "
                "write netlink command", interface);
        nlmsg_free(msg);
        nl_cb_put(cb);
        nl_socket_free(nl_sock);
        free(cblock->phyname);
        return -1;
    }

    while (err > 0) {
        /* fprintf(stderr, "DEBUG - processing messages\n"); */
        int r = nl_recvmsgs((struct nl_sock *) nl_sock, cb);
        if (r < 0 && err > 0)
            err = r;
    }

    nl_cb_put(cb);
    nlmsg_free(msg);
    nl_socket_free(nl_sock);

    free(cblock->phyname);
    cblock->phyname = NULL;

    if (err < 0) {
        snprintf(errstr, STATUS_MAX, "failed to fetch channels from interface '%s': "
                "netlink error %d", interface, err);
        free(cblock->freqs);
        return err;
    }

    if (cblock->oom) {
        snprintf(errstr, STATUS_MAX, "failed to fetch channels from interface '%s': "
                "out of memory", interface);
        free(cblock->freqs);
        return -1;
    }

    return 0;
}
#endif

int mac80211_get_freqs(const char *interface, struct mac80211_freq_info **ret_freqs,
        size_t *ret_nfreqs, int *ret_driver_10mhz, char *errstr) {
    *ret_freqs = NULL;
    *ret_nfreqs = 0;
    *ret_driver_10mhz = 0;

#ifndef HAVE_LINUX_NETLINK
    snprintf(errstr, STATUS_MAX, "Kismet was not compiled with netlink/nl80211 "
            "support, check the output of ./configure for why");
    return -1;
#else
    struct nl80211_channel_block cblock = { .keep_disabled = 1 };
    int ret;

    if ((ret = nl80211_dump_freqs(interface, &cblock, errstr)) < 0)
        return ret;

    *ret_freqs = cblock.freqs;
    *ret_nfreqs = cblock.nfreqs;
    *ret_driver_10mhz = cblock.driver_10mhz;

    return 0;
#endif
}

int mac80211_get_chanlist(const char *interface, unsigned int extended_flags, char *errstr,
        unsigned int default_ht20, unsigned int expand_ht20,
        char ***ret_chan_list, size_t *ret_num_chans) {
    *ret_chan_list = NULL;
    *ret_num_chans = 0;

#ifndef HAVE_LINUX_NETLINK
    snprintf(errstr, STATUS_MAX, "Kismet was not compiled with netlink/nl80211 "
            "support, check the output of ./configure for why");
    return -1;
#else
    struct nl80211_channel_block cblock = { .phyname = NULL };
    int ret;

    if ((ret = nl80211_dump_freqs(interface, &cblock, errstr)) < 0)
        return ret;

    ret = mac80211_build_chanlist(cblock.freqs, cblock.nfreqs, extended_flags,
            default_ht20, expand_ht20, ret_chan_list, ret_num_chans);
    free(cblock.freqs);

    if (ret < 0)
        snprintf(errstr, STATUS_MAX, "failed to build the channel list for interface '%s': "
                "out of memory", interface);

    return ret;
#endif
}

char *mac80211_find_parent(const char *interface) {
    DIR *devdir;
    struct dirent *devfile;
    char dirpath[2048];
    char *dev;
    FILE *namef;
    char phyname[256];

    /* The wiphy name, whatever it is called (it can be renamed and need not start
     * with 'phy') */
    snprintf(dirpath, 2048, "/sys/class/net/%s/phy80211/name", interface);

    if ((namef = fopen(dirpath, "r")) != NULL) {
        if (fgets(phyname, sizeof(phyname), namef) != NULL) {
            phyname[strcspn(phyname, "\n")] = 0;

            if (strlen(phyname) > 0) {
                fclose(namef);
                return strdup(phyname);
            }
        }

        fclose(namef);
    }

    /* Fall back to scanning the device for older kernels */
    snprintf(dirpath, 2048, "/sys/class/net/%s/phy80211/device", interface);

    if ((devdir = opendir(dirpath)) == NULL)
        return strdup("");

    while ((devfile = readdir(devdir)) != NULL) {
        if (strlen(devfile->d_name) < 9)
            continue;

        if (strncmp("ieee80211:phy", devfile->d_name, 13) == 0) {
            dev = strdup(devfile->d_name + 10);
            closedir(devdir);
            return dev;
        }

        if (strncmp("ieee80211", devfile->d_name, 9) == 0) {
            DIR *ieeedir;
            struct dirent *ieeefile;

            snprintf(dirpath, 2048, "/sys/class/net/%s/phy80211/device/ieee80211", 
                    interface);

            if ((ieeedir = opendir(dirpath)) != NULL) {
                while ((ieeefile = readdir(ieeedir)) != NULL) {
                    if (strncmp("phy", ieeefile->d_name, 3) == 0) {
                        dev = strdup(ieeefile->d_name);

                        closedir(ieeedir);
                        closedir(devdir);

                        return dev;
                    }
                }
            }

            if (ieeedir != NULL)
                closedir(ieeedir);
        }
    }

    closedir(devdir);
    return NULL;
}

#endif /* linux */

