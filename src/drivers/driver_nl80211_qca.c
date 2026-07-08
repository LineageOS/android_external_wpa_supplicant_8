/*
 * QCA-specific vendor operations for the nl80211 driver
 * Copyright (c) 2026, Qualcomm Innovation Center, Inc.
 *
 * This software may be distributed under the terms of the BSD license.
 * See README for more details.
 */

#include "includes.h"
#include <sys/types.h>
#include <net/if.h>
#include <sys/ioctl.h>

#include "common.h"
#include "linux_ioctl.h"
#include "driver_nl80211.h"
#ifndef HOSTAPD
#include "wpa_supplicant_i.h"
#endif /* HOSTAPD */
#include "config.h"
#ifdef ANDROID
#include "android_drv.h"
#include <sys/system_properties.h>
#endif /* ANDROID */

/*
 * Implemented in driver_cmd_nl80211.c (vendor lib).
 * Dispatches to the appropriate named QCA command handler (TWT, CSI,
 * GETSTATSBSSINFO, OEM callback, etc.).
 */

#if defined(CONFIG_DRIVER_NL80211_QCA_CMD_OFFLOAD) && !defined(MAINLINE_SUPPLICANT)
 /* Guard: only declare when building for vendor supplicant with offload
 * enabled. CONFIG_DRIVER_NL80211_QCA_CMD_OFFLOAD is set exclusively in
 * wpa_supplicant_qca_cflags (Android.bp) which is never pulled into the
 * mainline build. The !MAINLINE_SUPPLICANT check is a belt-and-suspenders
 * safety net for the transition period. Eventually
 * CONFIG_DRIVER_NL80211_QCA_CMD_OFFLOAD will be removed once offload is
 * the only supported path, at which point this declaration goes away too.
 *
 * Sets *handled = true if the command was owned (success or real error),
 * *handled = false if the command was not recognised and the caller should
 * fall through to the SIOCDEVPRIVATE+1 ioctl path.
 * When *handled == false the return value is 0 and must be discarded.
 */
int wpa_driver_nl80211_driver_cmd_dispatch(void *priv, char *cmd, char *buf,
					   size_t buf_len, bool *handled);
#endif /* CONFIG_DRIVER_NL80211_QCA_CMD_OFFLOAD && !MAINLINE_SUPPLICANT */

/* Return type for SETBAND ioctl - mirrors the enum in driver_cmd_nl80211.c
 * which is not exported via any shared header. */
enum {
	SEND_CHANNEL_CHANGE_EVENT = 0,
	DO_NOT_SEND_CHANNEL_CHANGE_EVENT,
};

typedef struct android_wifi_priv_cmd {
	char *buf;
	int used_len;
	int total_len;
} android_wifi_priv_cmd;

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

/*
 * Entry point registered in qca_vendor_ops.driver_cmd.
 *
 * Step 1: Dispatch to wpa_driver_nl80211_driver_cmd_dispatch() for all
 *         named QCA commands (TWT, CSI, station info, thermal, ANI, MCC
 *         quota, etc.) and the OEM callback dispatch path.
 *         If *handled == true the command was owned - return ret directly
 *         (success or real error).
 *         Guard: only called for vendor supplicant with offload enabled;
 *         must never be reached from the mainline supplicant.
 *
 * Step 2: If *handled == false, the command was not recognised by
 *         driver_cmd_nl80211.c - issue it via SIOCDEVPRIVATE+1 ioctl.
 */
int wpa_driver_nl80211_driver_cmd_qca(void *priv, char *cmd, char *buf,
				      size_t buf_len)
{
	struct i802_bss *bss = priv;
	struct wpa_driver_nl80211_data *drv;
	struct wpa_driver_nl80211_data *driver;
	struct ifreq ifr;
	android_wifi_priv_cmd priv_cmd;
	bool handled = false;
	int ret;

	if (!bss) {
		wpa_printf(MSG_ERROR, "%s: bss is NULL for cmd %s",
			   __func__, cmd);
		return -EINVAL;
	}
	drv = bss->drv;

#if defined(CONFIG_DRIVER_NL80211_QCA_CMD_OFFLOAD) && !defined(MAINLINE_SUPPLICANT)
	/*
	 * Step 1: Dispatch to the QCA named-command handler
	 * (driver_cmd_nl80211.c in the vendor lib).
	 *
	 * Guard: CONFIG_DRIVER_NL80211_QCA_CMD_OFFLOAD is set only for vendor
	 * builds (wpa_supplicant_qca_cflags in Android.bp); MAINLINE_SUPPLICANT
	 * is set for the mainline build and must never reach this path since
	 * the vendor lib is not linked there.
	 *
	 * Double-check: both conditions are required during the transition
	 * period. Eventually CONFIG_DRIVER_NL80211_QCA_CMD_OFFLOAD will be
	 * removed once offload is the only supported path, at which point
	 * this entire block (and this file) will be cleaned up.
	 */
	ret = wpa_driver_nl80211_driver_cmd_dispatch(priv, cmd, buf, buf_len,
						     &handled);
	if (handled)
		return ret; /* Command was owned: return its result (pass or fail) */
#endif /* CONFIG_DRIVER_NL80211_QCA_CMD_OFFLOAD && !MAINLINE_SUPPLICANT */

	/* Step 2: Command not recognised - fall through to SIOCDEVPRIVATE+1 */

#ifndef HOSTAPD
	/*
	 * Re-route commands received on a P2P dedicated interface (no netdev)
	 * to the parent netdevice.
	 */
	if (bss->ifindex <= 0 && bss->wdev_id > 0) {
		struct wpa_supplicant *wpa_s = (struct wpa_supplicant *)(drv->ctx);

		wpa_printf(MSG_DEBUG, "%s: Re-routing DRIVER cmd to parent iface",
			   __func__);
		if (wpa_s && wpa_s->parent) {
			bss = wpa_s->parent->drv_priv;
			drv = bss->drv;
			wpa_printf(MSG_DEBUG, "%s: Re-routing to iface: %s cmd (%s)",
				   __func__, bss->ifname, cmd);
		}
	}
#endif /* HOSTAPD */

	memset(&ifr, 0, sizeof(ifr));
	memset(&priv_cmd, 0, sizeof(priv_cmd));

	if (strlen(cmd) + 1 > buf_len) {
		wpa_printf(MSG_ERROR, "%s: cmd length is invalid", __func__);
		return -EINVAL;
	}
	os_memcpy(buf, cmd, strlen(cmd) + 1);
	os_strlcpy(ifr.ifr_name, bss->ifname, IFNAMSIZ);
	priv_cmd.buf = buf;
	priv_cmd.used_len = buf_len;
	priv_cmd.total_len = buf_len;
	ifr.ifr_data = &priv_cmd;

	ret = ioctl(drv->global->ioctl_sock, SIOCDEVPRIVATE + 1, &ifr);
	if (ret < 0) {
		/*
		 * On emulator based targets the SIOCDEVPRIVATE+1 ioctl is not
		 * supported and will fail. Check the board name via the Android
		 * system property ro.product.board; if it carries the cutf prefix
		 * the failure is expected and we return success to the caller.
		 */
#ifdef ANDROID
		char board[PROP_VALUE_MAX];

		__system_property_get("ro.product.board", board);
		wpa_printf(MSG_DEBUG, "%s: ro.product.board='%s' cmd='%s'",
			   __func__, board, cmd);
		if (strncmp(board, "cutf", 4) == 0) {
			wpa_printf(MSG_DEBUG,
				   "%s: emulator target, fallback to default driver_cmd(ret:%d errno:%d)",
				   __func__, ret, errno);
			ret = wpa_driver_nl80211_driver_cmd(bss, cmd, buf, buf_len);
		} else {
			wpa_printf(MSG_ERROR,
				   "%s: failed to issue private commands, ret:%d, errno:%d",
				   __func__, ret, errno);
		}
#endif /* ANDROID */
	} else {
		/* SETBAND returning DO_NOT_SEND_CHANNEL_CHANGE_EVENT suppresses
		 * the channel-change event */
		if ((os_strncasecmp(cmd, "SETBAND", 7) == 0) &&
		    ret == DO_NOT_SEND_CHANNEL_CHANGE_EVENT)
			return 0;

		ret = 0;
		if ((os_strcasecmp(cmd, "LINKSPEED") == 0) ||
		    (os_strcasecmp(cmd, "RSSI") == 0) ||
		    (os_strstr(cmd, "GET") != NULL))
			ret = strlen(buf);
		else if (os_strcasecmp(cmd, "P2P_DEV_ADDR") == 0)
			wpa_printf(MSG_DEBUG, "%s: P2P: Device address (" MACSTR ")",
				   __func__, MAC2STR(buf));
		else if (os_strcasecmp(cmd, "P2P_SET_PS") == 0)
			wpa_printf(MSG_DEBUG, "%s: P2P: %s", __func__, buf);
		else if (os_strcasecmp(cmd, "P2P_SET_NOA") == 0)
			wpa_printf(MSG_DEBUG, "%s: P2P: %s", __func__, buf);
		else if (os_strcasecmp(cmd, "STOP") == 0) {
			wpa_printf(MSG_DEBUG, "%s: %s", __func__, buf);
			dl_list_for_each(driver, &drv->global->interfaces,
					 struct wpa_driver_nl80211_data, list) {
				linux_set_iface_flags(drv->global->ioctl_sock,
						      driver->first_bss->ifname, 0);
				wpa_msg(drv->ctx, MSG_INFO,
					WPA_EVENT_DRIVER_STATE "STOPPED");
			}
		} else {
			wpa_printf(MSG_DEBUG, "%s %s len = %d, %zu",
				   __func__, buf, ret, buf_len);
		}
		wpa_driver_notify_country_change(drv->ctx, cmd);
	}
	return ret;
}

static int wpa_driver_set_p2p_noa_qca(void *priv, u8 count, int start,
				       int duration)
{
	char buf[MAX_DRV_CMD_SIZE];
	char reply_buf[MAX_DRV_CMD_SIZE];

	memset(buf, 0, sizeof(buf));
	memset(reply_buf, 0, sizeof(reply_buf));
	wpa_printf(MSG_DEBUG, "%s: Entry", __func__);
	snprintf(buf, sizeof(buf), "P2P_SET_NOA %d %d %d", count, start, duration);
	return wpa_driver_nl80211_driver_cmd_qca(priv, buf, reply_buf,
						 sizeof(reply_buf));
}

static int wpa_driver_get_p2p_noa_qca(void *priv __unused,
				       u8 *buf __unused,
				       size_t len __unused)
{
	/* TODO: Return 0 until p2p_presence is fully handled in the driver */
	return 0;
}

static int wpa_driver_set_p2p_ps_qca(void *priv, int legacy_ps, int opp_ps,
				      int ctwindow)
{
	char buf[MAX_DRV_CMD_SIZE];
	char reply_buf[MAX_DRV_CMD_SIZE];

	memset(buf, 0, sizeof(buf));
	memset(reply_buf, 0, sizeof(reply_buf));
	wpa_printf(MSG_DEBUG, "%s: Entry", __func__);
	snprintf(buf, sizeof(buf), "P2P_SET_PS %d %d %d",
		 legacy_ps, opp_ps, ctwindow);
	return wpa_driver_nl80211_driver_cmd_qca(priv, buf, reply_buf,
						 sizeof(reply_buf));
}

static int wpa_driver_set_ap_wps_p2p_ie_qca(
	void *priv __unused,
	const struct wpabuf *beacon __unused,
	const struct wpabuf *proberesp __unused,
	const struct wpabuf *assocresp __unused)
{
	return 0;
}

const struct wpa_driver_nl80211_vendor_ops qca_vendor_ops = {
	.driver_cmd  = wpa_driver_nl80211_driver_cmd_qca,
	.set_noa     = wpa_driver_set_p2p_noa_qca,
	.get_noa     = wpa_driver_get_p2p_noa_qca,
	.set_ps      = wpa_driver_set_p2p_ps_qca,
	.set_ap_wps_ie = wpa_driver_set_ap_wps_p2p_ie_qca,
};
