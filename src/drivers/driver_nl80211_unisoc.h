/*
 * Unisoc Technologies Co., Ltd OUI and vendor specific assignments
 * Copyright (c) 2026, Unisoc Technologies Co., Ltd.
 *
 * This software may be distributed under the terms of the BSD license.
 * See README for more details.
 */
#ifndef DRIVER_NL80211_UNISOC_H
#define DRIVER_NL80211_UNISOC_H

#include "includes.h"

#include "driver_nl80211.h"


struct nl80211_unisoc_pcl {
	unsigned int num;
	struct weighted_pcl *freq_list;
};

int nl80211_unisoc_do_acs(struct i802_bss *bss, struct drv_acs_params *params);
void unisoc_nl80211_acs_select_ch(struct i802_bss *bss,
				   const u8 *data, size_t len);
int nl80211_unisoc_get_pref_freq_list(void *priv, enum wpa_driver_if_type if_type,
				      unsigned int *num, struct weighted_pcl *freq_list);
int nl80211_unisoc_set_td_policy(void *priv, u32 td_policy);
int nl80211_unisoc_key_mgmt_set_key(struct wpa_driver_nl80211_data *drv,
				      const u8 *key, size_t key_len);
void nl80211_unisoc_get_features(struct wpa_driver_nl80211_data *drv);
int nl80211_unisoc_connect_ext(struct i802_bss *bss,
			       struct wpa_driver_associate_params *params);
#endif /* DRIVER_NL80211_UNISOC_H */
