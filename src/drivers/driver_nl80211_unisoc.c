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
			wpa_driver_notify_country_change(drv->ctx, cmd);
		}
	}
	return ret;
}

const struct wpa_driver_nl80211_vendor_ops unisoc_vendor_ops = {
	.driver_cmd = wpa_driver_nl80211_driver_cmd_unisoc,
};
