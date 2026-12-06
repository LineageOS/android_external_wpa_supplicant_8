/*
 * Unisoc Technologies Co., Ltd OUI and vendor specific assignments
 * Copyright (c) 2026, Unisoc Technologies Co., Ltd.
 *
 * This software may be distributed under the terms of the BSD license.
 * See README for more details.
 */

#include "includes.h"
#include <sys/types.h>
#include <fcntl.h>
#include <net/if.h>
#include <netlink/genl/genl.h>
#include <netlink/genl/ctrl.h>

#include "common.h"
#include "linux_ioctl.h"
#include "driver_nl80211.h"
#ifndef HOSTAPD
#include "wpa_supplicant_i.h"
#endif /* HOSTAPD */
#include "config.h"
#ifdef ANDROID
#include "android_drv.h"
#endif
#include "common/unisoc_vendor.h"
#include "driver_nl80211_unisoc.h"

#define CMD_MIRACAST_SET_MODE (5)

typedef struct android_wifi_priv_cmd {
	u64 buf;
	int used_len;
	int total_len;
} android_wifi_priv_cmd;

typedef struct driver_priv_cmd {
	u16 cmd;
	u16 len;
	char data[];
} driver_priv_cmd;

#ifndef HOSTAPD
static int wpa_driver_nl80211_get(struct wpa_supplicant *wpa_s, char *cmd, char *buf, size_t buflen)
{
	return 0;
}


static int wpa_driver_nl80211_set(struct wpa_supplicant *wpa_s, char *cmd, char *buf, size_t buflen)
{
	int ret = 0;
	char *value;
	value = os_strchr(cmd, ' ');
	if (value == NULL) {
		os_memcpy(buf, "INVALID COMMAND\n", 16);
		buflen = 16;
		return -1;
	}
	*value++ = '\0';
	os_memcpy(buf, "OK\n", 3);
	buflen = 3;
	wpa_printf(MSG_DEBUG, "%s set value : %s", __func__, value);
	if (os_strncasecmp(cmd, "rsn_overriding", 14) == 0) {
		wpa_s->conf->rsn_overriding = atoi(value);
	} else {
		/* Restore the space that was replaced by NULL to allow printing the
		* full command in the error message. */
		value[-1] = ' ';
		os_memcpy(buf, "UNKNOWN COMMAND\n", 16);
		buflen = 16;
		ret = -1;
	}
	return ret;
}
#else
static int hostapd_driver_nl80211_get(struct hostapd_data *hapd, char *cmd, char *buf, size_t buf_len)
{
	return 0;
}


static int hostapd_driver_nl80211_set(struct hostapd_data *hapd, char *cmd, char *buf, size_t buf_len)
{
	return 0;
}
#endif /* HOSTAPD */


static void wpa_driver_notify_country_change(void *ctx, char *cmd)
{
	if ((os_strncasecmp(cmd, "COUNTRY", 7) == 0) ||
	    (os_strncasecmp(cmd, "SETBAND", 7) == 0)) {
		union wpa_event_data event;

		os_memset(&event, 0, sizeof(event));
		event.channel_list_changed.initiator = REGDOM_SET_BY_USER;
		if (os_strncasecmp(cmd, "COUNTRY", 7) == 0) {
			event.channel_list_changed.type = REGDOM_TYPE_COUNTRY;
			if (os_strlen(cmd) > 9) {
				event.channel_list_changed.alpha2[0] = cmd[8];
				event.channel_list_changed.alpha2[1] = cmd[9];
			}
		} else {
			event.channel_list_changed.type = REGDOM_TYPE_UNKNOWN;
		}
		wpa_supplicant_event(ctx, EVENT_CHANNEL_LIST_CHANGED, &event);
	}
}


static int wpa_driver_nl80211_driver_cmd_unisoc(void *priv, char *cmd, char *buf,
				       size_t buf_len)
{
	struct i802_bss *bss = priv;
	struct wpa_driver_nl80211_data *drv = bss->drv;
	/* hostapd mode: drv->ctx is (struct hostapd_data *).
	 * wpa_supplicant mode: drv->ctx is (struct wpa_supplicant *). */
	struct hostapd_data *hapd = drv->hostapd ? (struct hostapd_data *)(drv->ctx) : NULL;
	struct ifreq ifr;
	android_wifi_priv_cmd priv_cmd;
	int ret = 0;

#ifndef HOSTAPD
	struct wpa_supplicant *wpa_s = drv->hostapd ? NULL : (struct wpa_supplicant *)(drv->ctx);
#endif /* HOSTAPD */

	wpa_printf(MSG_INFO, "%s, ifname : %s, cmd : %s", __func__, bss->ifname, cmd);

	os_memset(&ifr, 0, sizeof(ifr));
	os_memset(&priv_cmd, 0, sizeof(priv_cmd));

#ifndef HOSTAPD
	if (bss->ifindex <= 0 && bss->wdev_id > 0) {
		/* DRIVER CMD received on the DEDICATED P2P Interface which doesn't
		 * have an NETDEVICE associated with it. So we have to re-route the
		 * command to the parent NETDEVICE
		 */
		wpa_printf(MSG_DEBUG, "Re-routing DRIVER cmd to parent iface");
		if (wpa_s && wpa_s->parent) {
			/* Update the nl80211 pointers corresponding to parent iface */
			bss = wpa_s->parent->drv_priv;
			drv = bss->drv;
			wpa_printf(MSG_DEBUG, "Re-routing command to iface: %s"
					      " cmd (%s)", bss->ifname, cmd);
		}
	}
#endif /* HOSTAPD */
	os_strlcpy(ifr.ifr_name, bss->ifname, IFNAMSIZ);
	ifr.ifr_name[IFNAMSIZ - 1] = '\0';

	if (os_strncasecmp(cmd, "get", 3) == 0) {
#ifndef HOSTAPD
		return wpa_driver_nl80211_get(wpa_s, cmd + 4, buf, buf_len);
#else
		return hostapd_driver_nl80211_get(hapd, cmd + 4, buf, buf_len);
#endif /* HOSTAPD */
	} else if (os_strncasecmp(cmd, "set", 3) == 0) {
#ifndef HOSTAPD
		return wpa_driver_nl80211_set(wpa_s, cmd + 4, buf, buf_len);
#else
		return hostapd_driver_nl80211_set(hapd, cmd + 4, buf, buf_len);
#endif /* HOSTAPD */
	} else if (os_strcasecmp(cmd, "MACADDR") == 0) {
		u8 macaddr[ETH_ALEN] = {};
		ret = linux_get_ifhwaddr(drv->global->ioctl_sock, bss->ifname, macaddr);
		if (!ret)
			ret = os_snprintf(buf, buf_len, "Macaddr = " MACSTR "\n", MAC2STR(macaddr));
	} else if (os_strncasecmp(cmd, "MIRACAST", 8) == 0) {
		struct driver_priv_cmd *miracast;
		int value = atoi(cmd + 8);
		os_memset(buf, 0, buf_len);
		miracast = (struct driver_priv_cmd *)buf;
		miracast->cmd = CMD_MIRACAST_SET_MODE;
		miracast->len = sizeof(int);
		os_memcpy(miracast->data, &value, sizeof(value));
		priv_cmd.buf = (u64)(uintptr_t)miracast;
		priv_cmd.used_len = sizeof(*miracast) + miracast->len;
		priv_cmd.total_len = priv_cmd.used_len;
		ifr.ifr_data = &priv_cmd;
		if ((ret = ioctl(drv->global->ioctl_sock, SIOCDEVPRIVATE + 2, &ifr)) < 0)
			wpa_printf(MSG_ERROR, "%s: failed to issue private command: %s, errno : %s", __func__,
				cmd, strerror(errno));
	} else if (os_strncasecmp(cmd, "P2PMACADDR", 10) == 0) {
		if (os_strlen(cmd) == 11 + ETH_ALEN) {
			char p2pMac[MAX_DRV_CMD_SIZE];
			os_memset(p2pMac, 0, sizeof(p2pMac));
			os_memcpy(p2pMac, cmd, 11 + ETH_ALEN);
			priv_cmd.buf = (u64)(uintptr_t)p2pMac;
			priv_cmd.used_len = sizeof(p2pMac);
			priv_cmd.total_len = sizeof(p2pMac);
			ifr.ifr_data = &priv_cmd;
			if ((ret = ioctl(drv->global->ioctl_sock, SIOCDEVPRIVATE + 6, &ifr)) < 0)
				wpa_printf(MSG_ERROR, "%s: failed to issue private command: %s, errno : %s", __func__,
					cmd, strerror(errno));
		} else {
			wpa_printf(MSG_ERROR, "invalid parameter");
			ret = -1;
		}
	} else if (os_strncasecmp(cmd, "SETSUSPENDMODE", 14) == 0) {
		char mode[MAX_DRV_CMD_SIZE];
		os_memset(mode, 0, sizeof(mode));
		os_strlcpy(mode, cmd, sizeof(mode));
		priv_cmd.buf = (u64)(uintptr_t)mode;
		priv_cmd.used_len = sizeof(mode);
		priv_cmd.total_len = sizeof(mode);
		ifr.ifr_data = &priv_cmd;
		if ((ret = ioctl(drv->global->ioctl_sock, SIOCDEVPRIVATE + 4, &ifr)) < 0)
			wpa_printf(MSG_ERROR, "%s: failed to issue private command: %s, errno : %s", __func__,
				cmd, strerror(errno));
	} else {
		os_strlcpy(buf, cmd, buf_len);
		priv_cmd.buf = (u64)(uintptr_t)buf;
		priv_cmd.used_len = buf_len;
		priv_cmd.total_len = buf_len;
		ifr.ifr_data = &priv_cmd;
		if ((ret = ioctl(drv->global->ioctl_sock, SIOCDEVPRIVATE + 1, &ifr)) < 0) {
			wpa_printf(MSG_ERROR, "%s: failed to issue private command: %s, errno : %s", __func__,
				cmd, strerror(errno));
		} else {
			ret = strlen(buf);
			wpa_driver_notify_country_change(drv->ctx, cmd);
			wpa_printf(MSG_DEBUG, "%s %s len = %d", __func__, buf, ret);
		}
	}
	return ret;
}


const struct wpa_driver_nl80211_vendor_ops unisoc_vendor_ops = {
	.driver_cmd = wpa_driver_nl80211_driver_cmd_unisoc,
};


static void nl80211_nlmsg_clear(struct nl_msg *msg)
{
	/*
	 * Clear nlmsg data, e.g., to make sure key material is not left in
	 * heap memory for unnecessarily long time.
	 */
	if (msg) {
		struct nlmsghdr *hdr = nlmsg_hdr(msg);
		void *data = nlmsg_data(hdr);
		/*
		 * This would use nlmsg_datalen() or the older nlmsg_len() if
		 * only libnl were to maintain a stable API.. Neither will work
		 * with all released versions, so just calculate the length
		 * here.
		 */
		int len = hdr->nlmsg_len - NLMSG_HDRLEN;

		os_memset(data, 0, len);
	}
}


int nl80211_unisoc_do_acs(struct i802_bss *bss,
				      struct drv_acs_params *params)
{
	struct nl_msg *msg;
	struct nlattr *data;
	int ret = -1;
	struct wpa_driver_nl80211_data *drv = bss->drv;
	int mode = params->hw_mode;
	int freq_list_len = 0;
	u8 *ch_list = NULL;

	if (mode < HOSTAPD_MODE_IEEE80211B || mode >= NUM_HOSTAPD_MODES)
		return -1;
	if (params->freq_list)
		freq_list_len = int_array_len(params->freq_list);
	msg = nl80211_bss_msg(bss, 0, NL80211_CMD_VENDOR);
	if (!msg ||
	    nla_put_u32(msg, NL80211_ATTR_VENDOR_ID, OUI_UNISOC) ||
	    nla_put_u32(msg, NL80211_ATTR_VENDOR_SUBCMD, UNISOC_NL80211_VENDOR_SUBCMD_DO_ACS) ||
	    !(data = nla_nest_start(msg, NL80211_ATTR_VENDOR_DATA)) ||
	    nla_put_u8(msg, UNISOC_VENDOR_ATTR_ACS_HW_MODE, mode) ||
	    (params->ht_enabled && nla_put_flag(msg, UNISOC_VENDOR_ATTR_ACS_HT_ENABLED)) ||
	    (params->ht40_enabled && nla_put_flag(msg, UNISOC_VENDOR_ATTR_ACS_HT40_ENABLED)) ||
	    (params->vht_enabled && nla_put_flag(msg, UNISOC_VENDOR_ATTR_ACS_VHT_ENABLED)) ||
	    (params->eht_enabled && nla_put_flag(msg, UNISOC_VENDOR_ATTR_ACS_EHT_ENABLED)) ||
	    nla_put_u16(msg, UNISOC_VENDOR_ATTR_ACS_CHWIDTH, params->ch_width) ||
		(freq_list_len > 0 && nla_put(msg, UNISOC_VENDOR_ATTR_ACS_FREQ_LIST,
			sizeof(int) * freq_list_len, params->freq_list)) ||
	    (params->edmg_enabled && nla_put_flag(msg, UNISOC_VENDOR_ATTR_ACS_EDMG_ENABLED)) ||
	    (params->link_id != NL80211_DRV_LINK_ID_NA && nla_put_u8(msg, UNISOC_VENDOR_ATTR_ACS_LINK_ID,
			params->link_id)))
		goto fail;
	nla_nest_end(msg, data);

	wpa_printf(MSG_DEBUG,
		   "nl80211: ACS Params: HW_MODE: %d HT: %d HT40: %d VHT: %d EHT: %d BW: %d EDMG: %d, link_id: %d",
		   params->hw_mode, params->ht_enabled, params->ht40_enabled,
		   params->vht_enabled, params->eht_enabled, params->ch_width,
		   params->edmg_enabled, params->link_id);

	ret = send_and_recv_cmd(drv, msg);
	if (ret) {
		wpa_printf(MSG_ERROR, "nl80211: Failed to invoke driver ACS function: %s", strerror(-ret));
	}
	msg = NULL;
fail:
	nlmsg_free(msg);
	return ret;
}


void unisoc_nl80211_acs_select_ch(struct i802_bss *bss,
				   const u8 *data, size_t len)
{
	struct nlattr *tb[UNISOC_VENDOR_ATTR_ACS_MAX + 1];
	union wpa_event_data event;
	struct wpa_driver_nl80211_data *drv = bss->drv;

	wpa_printf(MSG_DEBUG, "nl80211: ACS channel selection vendor event received");

	if (nla_parse(tb, UNISOC_VENDOR_ATTR_ACS_MAX, (struct nlattr *) data, len, NULL) ||
	    !tb[UNISOC_VENDOR_ATTR_ACS_PRIMARY_FREQUENCY])
		return;

	os_memset(&event, 0, sizeof(event));
	event.acs_selected_channels.hw_mode = NUM_HOSTAPD_MODES;
	if (tb[UNISOC_VENDOR_ATTR_ACS_HW_MODE]) {
		event.acs_selected_channels.hw_mode = nla_get_u8(tb[UNISOC_VENDOR_ATTR_ACS_HW_MODE]);
		if (event.acs_selected_channels.hw_mode == NUM_HOSTAPD_MODES ||
		    event.acs_selected_channels.hw_mode ==
		    HOSTAPD_MODE_IEEE80211ANY) {
			wpa_printf(MSG_ERROR, "nl80211: Invalid hw_mode %d in ACS selection event",
				   event.acs_selected_channels.hw_mode);
			return;
		}
	}

	if (tb[UNISOC_VENDOR_ATTR_ACS_PRIMARY_FREQUENCY]) {
		event.acs_selected_channels.pri_freq = nla_get_u32(tb[UNISOC_VENDOR_ATTR_ACS_PRIMARY_FREQUENCY]);
	}
	if (tb[UNISOC_VENDOR_ATTR_ACS_CHWIDTH])
		event.acs_selected_channels.ch_width = nla_get_u16(tb[UNISOC_VENDOR_ATTR_ACS_CHWIDTH]);
	if (event.acs_selected_channels.ch_width > 20 && !tb[UNISOC_VENDOR_ATTR_ACS_SECONDARY_FREQUENCY]) {
		   wpa_printf(MSG_ERROR, "nl80211: No secondary frequency provided for bandWidth : %d",
				   event.acs_selected_channels.ch_width);
		   return;
	}
	if (tb[UNISOC_VENDOR_ATTR_ACS_SECONDARY_FREQUENCY])
		event.acs_selected_channels.sec_freq = nla_get_u32(tb[UNISOC_VENDOR_ATTR_ACS_SECONDARY_FREQUENCY]);
	if (tb[UNISOC_VENDOR_ATTR_ACS_EDMG_CHANNEL])
		event.acs_selected_channels.edmg_channel = nla_get_u8(tb[UNISOC_VENDOR_ATTR_ACS_EDMG_CHANNEL]);
	if (tb[UNISOC_VENDOR_ATTR_ACS_VHT_SEG0_CENTER_CHANNEL])
		event.acs_selected_channels.vht_seg0_center_ch =
			nla_get_u8(tb[UNISOC_VENDOR_ATTR_ACS_VHT_SEG0_CENTER_CHANNEL]);
	if (tb[UNISOC_VENDOR_ATTR_ACS_VHT_SEG1_CENTER_CHANNEL])
		event.acs_selected_channels.vht_seg1_center_ch =
			nla_get_u8(tb[UNISOC_VENDOR_ATTR_ACS_VHT_SEG1_CENTER_CHANNEL]);
	if (tb[UNISOC_VENDOR_ATTR_ACS_PUNCTURE_BITMAP])
		event.acs_selected_channels.puncture_bitmap =
			nla_get_u16(tb[UNISOC_VENDOR_ATTR_ACS_PUNCTURE_BITMAP]);
	if (tb[UNISOC_VENDOR_ATTR_ACS_LINK_ID])
		event.acs_selected_channels.link_id = nla_get_u8(tb[UNISOC_VENDOR_ATTR_ACS_LINK_ID]);
	else
		event.acs_selected_channels.link_id = -1;

	wpa_printf(MSG_INFO,
		   "nl80211: ACS Results: PFreq: %d SFreq: %d BW: %d VHT0: %d VHT1: %d HW_MODE: %d EDMGCH: %d PUNCBITMAP: 0x%x, LinkId: %d",
		   event.acs_selected_channels.pri_freq,
		   event.acs_selected_channels.sec_freq,
		   event.acs_selected_channels.ch_width,
		   event.acs_selected_channels.vht_seg0_center_ch,
		   event.acs_selected_channels.vht_seg1_center_ch,
		   event.acs_selected_channels.hw_mode,
		   event.acs_selected_channels.edmg_channel,
		   event.acs_selected_channels.puncture_bitmap,
		   event.acs_selected_channels.link_id);
	wpa_supplicant_event(bss->ctx, EVENT_ACS_CHANNEL_SELECTED, &event);
}


static void unisoc_get_pcl_attr_values(struct weighted_pcl *wpcl, struct nlattr *nl[])
{
	if (nl[UNISOC_VENDOR_ATTR_PCL_FREQ])
		wpcl->freq = nla_get_u32(nl[UNISOC_VENDOR_ATTR_PCL_FREQ]);
	if (nl[UNISOC_VENDOR_ATTR_PCL_WEIGHT])
		wpcl->weight = nla_get_u8(nl[UNISOC_VENDOR_ATTR_PCL_WEIGHT]);
	if (nl[UNISOC_VENDOR_ATTR_PCL_FLAG]) {
		u32 flags = nla_get_u32(nl[UNISOC_VENDOR_ATTR_PCL_FLAG]);

		wpcl->flag = 0;
		if (flags & BIT(0))
			wpcl->flag |= WEIGHTED_PCL_GO;
		if (flags & BIT(1))
			wpcl->flag |= WEIGHTED_PCL_CLI;
		if (flags & BIT(2))
			wpcl->flag |= WEIGHTED_PCL_MUST_CONSIDER;
		if (flags & BIT(3))
			wpcl->flag |= WEIGHTED_PCL_EXCLUDE;
	} else {
		wpcl->flag = WEIGHTED_PCL_GO | WEIGHTED_PCL_CLI;
	}
}


static int unisoc_preferred_freq_info_handler(struct nl_msg *msg, void *arg)
{
	struct nlattr *tb[NL80211_ATTR_MAX + 1];
	struct genlmsghdr *gnlh = nlmsg_data(nlmsg_hdr(msg));
	struct nl80211_unisoc_pcl *param = arg;
	struct nlattr *nl_vend, *attr;
	enum unisoc_iface_type iface_type;
	struct nlattr *tb_vendor[UNISOC_VENDOR_ATTR_MAX + 1];
	struct nlattr *nl_pcl[UNISOC_VENDOR_ATTR_PCL_MAX + 1];
	unsigned int num, max_num;
	u32 *freqs;

	nla_parse(tb, NL80211_ATTR_MAX, genlmsg_attrdata(gnlh, 0),
		  genlmsg_attrlen(gnlh, 0), NULL);

	nl_vend = tb[NL80211_ATTR_VENDOR_DATA];
	if (!nl_vend) return NL_SKIP;

	nla_parse(tb_vendor, UNISOC_VENDOR_ATTR_MAX,
		  nla_data(nl_vend), nla_len(nl_vend), NULL);

	attr = tb_vendor[UNISOC_VENDOR_ATTR_GET_PREFERRED_FREQ_LIST_IFACE_TYPE];
	if (!attr) {
		wpa_printf(MSG_ERROR, "nl80211: iface_type couldn't be found");
		param->num = 0;
		return NL_SKIP;
	}

	iface_type = (enum unisoc_iface_type) nla_get_u32(attr);
	wpa_printf(MSG_DEBUG, "nl80211: Driver returned iface_type=%d", iface_type);

	attr = tb_vendor[UNISOC_VENDOR_ATTR_GET_PREFERRED_FREQ_LIST_WEIGHED_PCL];
	if (attr) {
		int rem;
		struct nlattr *wpcl = attr;
		unsigned int i;

		num = 0;
		nla_for_each_nested(attr, wpcl, rem) {
			if (num == param->num)
				break; /* not enough room for all entries */
			if (nla_parse(nl_pcl, UNISOC_VENDOR_ATTR_PCL_MAX,
				      nla_data(attr), nla_len(attr), NULL)) {
				wpa_printf(MSG_ERROR, "nl80211: Failed to parse PCL info");
				param->num = 0;
				return NL_SKIP;
			}
			unisoc_get_pcl_attr_values(&param->freq_list[num], nl_pcl);
			num++;
		}
		param->num = num;

		/* Sort frequencies based on their weight */
		for (i = 0; i < num; i++) {
			unsigned int j;

			for (j = i + 1; j < num; j++) {
				if (param->freq_list[i].weight <
				    param->freq_list[j].weight) {
					struct weighted_pcl tmp;

					tmp = param->freq_list[i];
					param->freq_list[i] =
						param->freq_list[j];
					param->freq_list[j] = tmp;
				}
			}
		}
	} else if (tb_vendor[UNISOC_VENDOR_ATTR_GET_PREFERRED_FREQ_LIST]) {
		wpa_printf(MSG_DEBUG,
			   "nl80211: Driver does not provide weighted PCL; use the non-weighted variant");
		attr = tb_vendor[UNISOC_VENDOR_ATTR_GET_PREFERRED_FREQ_LIST];
		/*
		 * param->num has the maximum number of entries for which there
		 * is room in the freq_list provided by the caller.
		 */
		freqs = nla_data(attr);
		max_num = nla_len(attr) / sizeof(u32);
		if (max_num > param->num)
			max_num = param->num;
		for (num = 0; num < max_num; num++) {
			param->freq_list[num].freq = freqs[num];
			param->freq_list[num].flag = WEIGHTED_PCL_GO | WEIGHTED_PCL_CLI;
		}
		param->num = num;
	} else {
		wpa_printf(MSG_ERROR,
			   "nl80211: preferred_freq_list couldn't be found");
		param->num = 0;
		return NL_SKIP;
	}
	return NL_SKIP;
}


int nl80211_unisoc_get_pref_freq_list(void *priv, enum wpa_driver_if_type if_type,
				      unsigned int *num, struct weighted_pcl *freq_list)
{
	struct i802_bss *bss = priv;
	struct wpa_driver_nl80211_data *drv = bss->drv;
	struct nl_msg *msg;
	int ret;
	unsigned int i;
	struct nlattr *params;
	struct nl80211_unisoc_pcl param;
	enum unisoc_iface_type iface_type;

	if (!drv->get_pref_freq_list)
		return -1;

	if (if_type == WPA_IF_P2P_GO) {
		iface_type = UNISOC_IFACE_TYPE_P2P_GO;
	} else if (if_type == WPA_IF_P2P_CLIENT) {
		iface_type = UNISOC_IFACE_TYPE_P2P_CLIENT;
	} else {
		wpa_printf(MSG_ERROR, "%s iface type %d not supported", __func__, if_type);
		return -1;
	}

	param.num = *num;
	param.freq_list = freq_list;

	if (!(msg = nl80211_bss_msg(bss, 0, NL80211_CMD_VENDOR)) ||
	    nla_put_u32(msg, NL80211_ATTR_IFINDEX, drv->ifindex) ||
	    nla_put_u32(msg, NL80211_ATTR_VENDOR_ID, OUI_UNISOC) ||
	    nla_put_u32(msg, NL80211_ATTR_VENDOR_SUBCMD, UNISOC_NL80211_VENDOR_SUBCMD_GET_PREFERRED_FREQ_LIST) ||
	    !(params = nla_nest_start(msg, NL80211_ATTR_VENDOR_DATA)) ||
	    nla_put_u32(msg, UNISOC_VENDOR_ATTR_GET_PREFERRED_FREQ_LIST_IFACE_TYPE, iface_type)) {
		wpa_printf(MSG_ERROR, "%s: err in adding vendor_cmd and vendor_data", __func__);
		nlmsg_free(msg);
		return -1;
	}
	nla_nest_end(msg, params);

	if (freq_list) os_memset(freq_list, 0, *num * sizeof(struct weighted_pcl));
	ret = send_and_recv_resp(drv, msg, unisoc_preferred_freq_info_handler, &param);
	if (ret) {
		wpa_printf(MSG_ERROR, "%s: err in send_and_recv_resp", __func__);
		return ret;
	}

	*num = param.num;

	for (i = 0; i < *num; i++) {
		wpa_printf(MSG_DEBUG, "nl80211: preferred_channel_list[%d]=%d[%d]:0x%x",
			   i, freq_list[i].freq, freq_list[i].weight, freq_list[i].flag);
	}

	return 0;
}


int nl80211_unisoc_set_td_policy(void *priv, u32 td_policy)
{
	struct i802_bss *bss = priv;
	struct wpa_driver_nl80211_data *drv = bss->drv;
	struct nl_msg *msg;
	int ret;
	struct nlattr *params;

	if (!(msg = nl80211_drv_msg(drv, 0, NL80211_CMD_VENDOR)) ||
	    nla_put_u32(msg, NL80211_ATTR_VENDOR_ID, OUI_UNISOC) ||
	    nla_put_u32(msg, NL80211_ATTR_VENDOR_SUBCMD, UNISOC_NL80211_VENDOR_SUBCMD_SET_TD_POLICY) ||
	    !(params = nla_nest_start(msg, NL80211_ATTR_VENDOR_DATA)) ||
	    nla_put_u32(msg, UNISOC_VENDOR_ATTR_TD_POLICY, td_policy)) {
		nl80211_nlmsg_clear(msg);
		nlmsg_free(msg);
		return -ENOBUFS;
	}
	nla_nest_end(msg, params);
	wpa_printf(MSG_DEBUG, "nl80211: Transition Disable Policy %d\n", td_policy);

	ret = send_and_recv_cmd(drv, msg);
	if (ret) {
		wpa_printf(MSG_DEBUG, "nl80211: Transition Disable setting failed: ret=%d (%s)",
			ret, strerror(-ret));
	}

	return ret;
}


int nl80211_unisoc_key_mgmt_set_key(struct wpa_driver_nl80211_data *drv,
				      const u8 *key, size_t key_len)
{
	struct nl_msg *msg;
	int ret;

	if (!drv || !key || key_len == 0 || key_len > PMK_LEN_MAX)
		return -EINVAL;

	msg = nl80211_drv_msg(drv, 0, NL80211_CMD_VENDOR);
	if (!msg)
		return -1;
	if (nla_put_u32(msg, NL80211_ATTR_VENDOR_ID, OUI_UNISOC) ||
	    nla_put_u32(msg, NL80211_ATTR_VENDOR_SUBCMD,
			UNISOC_NL80211_VENDOR_SUBCMD_KEY_MGMT_SET_KEY) ||
	    nla_put(msg, NL80211_ATTR_VENDOR_DATA, key_len, key)) {
		nl80211_nlmsg_clear(msg);
		nlmsg_free(msg);
		return -1;
	}
	ret = send_and_recv_cmd(drv, msg);
	if (ret) {
		wpa_printf(MSG_DEBUG, "nl80211: Key management set key failed: ret=%d (%s)",
			   ret, strerror(-ret));
	}

	return ret;
}


struct unisoc_features_info {
	u8 *flags;
	size_t flags_len;
};


static int check_feature(enum unisoc_vendor_features feature,
			 struct unisoc_features_info *info)
{
	size_t idx = feature / 8;
	return info && info->flags && (idx < info->flags_len) &&
		(info->flags[idx] & BIT(feature % 8));
}


static int features_info_handler(struct nl_msg *msg, void *arg)
{
	struct nlattr *tb[NL80211_ATTR_MAX + 1];
	struct genlmsghdr *gnlh = nlmsg_data(nlmsg_hdr(msg));
	struct unisoc_features_info *info = arg;
	struct nlattr *nl_vend, *attr;

	nla_parse(tb, NL80211_ATTR_MAX, genlmsg_attrdata(gnlh, 0),
		  genlmsg_attrlen(gnlh, 0), NULL);

	nl_vend = tb[NL80211_ATTR_VENDOR_DATA];
	if (nl_vend) {
		struct nlattr *tb_vendor[UNISOC_VENDOR_ATTR_MAX + 1];

		if (nla_parse(tb_vendor, UNISOC_VENDOR_ATTR_MAX,
			  nla_data(nl_vend), nla_len(nl_vend), NULL) < 0)
			return NL_SKIP;

		attr = tb_vendor[UNISOC_VENDOR_ATTR_FEATURE_FLAGS];
		if (attr && !info->flags) {
			int len = nla_len(attr);
			if (len > 0) {
				info->flags = os_malloc(len);
				if (info->flags) {
					os_memcpy(info->flags, nla_data(attr), len);
					info->flags_len = len;
				}
			}
		}
	}

	return NL_SKIP;
}


void nl80211_unisoc_get_features(struct wpa_driver_nl80211_data *drv)
{
	struct nl_msg *msg;
	struct unisoc_features_info info;
	int ret;

	if (!drv->get_features_vendor_cmd_avail)
		return;

	if (!(msg = nl80211_drv_msg(drv, 0, NL80211_CMD_VENDOR)) ||
	    nla_put_u32(msg, NL80211_ATTR_VENDOR_ID, OUI_UNISOC) ||
	    nla_put_u32(msg, NL80211_ATTR_VENDOR_SUBCMD,
			UNISOC_NL80211_VENDOR_SUBCMD_GET_FEATURES)) {
		nlmsg_free(msg);
		return;
	}

	os_memset(&info, 0, sizeof(info));
	ret = send_and_recv_resp(drv, msg, features_info_handler, &info);
	if (ret || !info.flags) {
		os_free(info.flags);
		return;
	}

	if (check_feature(UNISOC_VENDOR_FEATURE_KEY_MGMT_OFFLOAD, &info)) {
		wpa_printf(MSG_DEBUG, "The driver supports KEY_MGMT_OFFLOAD");
		drv->capa.flags |= WPA_DRIVER_FLAGS_KEY_MGMT_OFFLOAD;
	}

	if (check_feature(UNISOC_VENDOR_FEATURE_SUPPORT_HW_MODE_ANY, &info)) {
		wpa_printf(MSG_DEBUG, "The driver supports HW_MODE_ANY");
		drv->capa.flags |= WPA_DRIVER_FLAGS_SUPPORT_HW_MODE_ANY;
	}

	if (check_feature(UNISOC_VENDOR_FEATURE_RSN_OVERRIDE_STA, &info)) {
		wpa_printf(MSG_DEBUG, "The driver supports RSN overriding in STA mode");
		drv->capa.flags2 |= WPA_DRIVER_FLAGS2_RSN_OVERRIDE_STA;
	}
	os_free(info.flags);
}


static void unisoc_connect_ext_feature_set(u8 *features,
				    enum unisoc_connect_ext_features idx)
{
	u8 *idx_byte;
	if (idx < 0 || idx > UNISOC_CONNECT_EXT_FEATURE_MAX || !features)
		return;
	idx_byte = &features[idx / 8];
	*idx_byte |= BIT(idx % 8);
}


int nl80211_unisoc_connect_ext(struct i802_bss *bss,
			       struct wpa_driver_associate_params *params)
{
	struct nl_msg *msg;
	struct nlattr *attr;
	struct wpa_driver_nl80211_data *drv = bss->drv;
	u8 features[(UNISOC_CONNECT_EXT_FEATURE_MAX + 8) / 8] = {0};

	if (!drv->connect_ext_vendor_cmd_avail)
		return -1;

	wpa_printf(MSG_DEBUG, "nl80211: Connect_ext (ifindex=%d)", bss->ifindex);

	if (!(msg = nl80211_bss_msg(bss, 0, NL80211_CMD_VENDOR)) ||
	    nla_put_u32(msg, NL80211_ATTR_VENDOR_ID, drv->chip_vendor_id) ||
	    nla_put_u32(msg, NL80211_ATTR_VENDOR_SUBCMD,
			UNISOC_NL80211_VENDOR_SUBCMD_CONNECT_EXT))
		goto fail;

	attr = nla_nest_start(msg, NL80211_ATTR_VENDOR_DATA);
	if (!attr)
		goto fail;

	if (params->rsn_overriding) {
		wpa_printf(MSG_DEBUG, "UNISOC - RSN overriding");
		unisoc_connect_ext_feature_set(features, UNISOC_CONNECT_EXT_FEATURE_RSNO);
	}

	if (nla_put(msg, UNISOC_VENDOR_ATTR_CONNECT_EXT_FEATURES,
		    sizeof(features), features))
		goto fail;

	if (params->bssid_filter && params->bssid_filter_count) {
		struct nlattr *bssid_list;
		unsigned int i;

		bssid_list = nla_nest_start(
			msg, UNISOC_VENDOR_ATTR_CONNECT_EXT_ALLOWED_BSSIDS);
		if (!bssid_list)
			goto fail;

		for (i = 0; i < params->bssid_filter_count; i++) {
			wpa_printf(MSG_DEBUG, "- bssid_filter[%d]=" MACSTR, i,
				   MAC2STR(&params->bssid_filter[i * ETH_ALEN]));
			if (nla_put(msg, i + 1, ETH_ALEN,
				    &params->bssid_filter[i * ETH_ALEN]))
				goto fail;
		}

		nla_nest_end(msg, bssid_list);
	}

	nla_nest_end(msg, attr);

	return send_and_recv_cmd(drv, msg);

fail:
	nlmsg_free(msg);
	return -1;
}
