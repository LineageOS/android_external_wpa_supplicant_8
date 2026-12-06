/*
 * Unisoc Technologies Co., Ltd OUI and vendor specific assignments
 * Copyright (c) 2026, Unisoc Technologies Co., Ltd.
 *
 * This software may be distributed under the terms of the BSD license.
 * See README for more details.
 */

#ifndef UNISOC_VENDOR_H
#define UNISOC_VENDOR_H

/*
 * This file is a registry of identifier assignments from the Unisoc
 * OUI 40:45:DA for purposes other than MAC address assignment.
 */

#define OUI_UNISOC    0x4045da

/**
 * enum unisoc_nl80211_vendor_subcmds - UNISOC 80211 vendor subcommands identifiers
 *
 * @UNISOC_NL80211_VENDOR_SUBCMD_UNSPEC: Reserved value 0
 * @UNISOC_NL80211_VENDOR_SUBCMD_SET_TD_POLICY: Transition mode command which is used to
 *     tell driver/firmware to avoid roaming with low security
 * @UNISOC_NL80211_VENDOR_SUBCMD_KEY_MGMT_SET_KEY: Set key operation that can be used to
 *     configure PMK to the driver even when not connected.
 * @UNISOC_NL80211_VENDOR_SUBCMD_DO_ACS: ACS command/event which is used to
 *     invoke the ACS function in device and pass selected channels to hostapd.
 * @UNISOC_NL80211_VENDOR_SUBCMD_GET_FEATURES: Command to get the features supported
 *     by the driver. enum unisoc_vendor_features defines the possible features that
 *     are encoded in UNISOC_VENDOR_ATTR_FEATURE_FLAGS
 * @UNISOC_NL80211_VENDOR_SUBCMD_GET_PREFERRED_FREQ_LIST: Command to get P2P prefered
 *     frequency list
 * @UNISOC_NL80211_VENDOR_SUBCMD_CONNECT_EXT: indicate additional information to be
 *     considered for the subsequent (re)association request attempts with %NL80211_CMD_CONNECT
 *     or entire duration of the connection established including the roams triggered by the
 *     driver internally due to other vendor interfaces/driver internal logic
 */
enum unisoc_nl80211_vendor_subcmds {
	UNISOC_NL80211_VENDOR_SUBCMD_UNSPEC = 0,
	UNISOC_NL80211_VENDOR_SUBCMD_SET_TD_POLICY = 10,
	UNISOC_NL80211_VENDOR_SUBCMD_KEY_MGMT_SET_KEY = 50,
	UNISOC_NL80211_VENDOR_SUBCMD_DO_ACS = 54,
	UNISOC_NL80211_VENDOR_SUBCMD_GET_FEATURES = 55,
	UNISOC_NL80211_VENDOR_SUBCMD_GET_PREFERRED_FREQ_LIST = 103,
	UNISOC_NL80211_VENDOR_SUBCMD_CONNECT_EXT = 250,
	UNISOC_NL80211_VENDOR_SUBCMD_AFTER_LAST,
	UNISOC_NL80211_VENDOR_SUBCMD_MAX = UNISOC_NL80211_VENDOR_SUBCMD_AFTER_LAST - 1,
};

/**
 * enum unisoc_nl80211_vendor_attr_acs_offload - Define attributes to be used with
 * vendor command/event UNISOC_NL80211_VENDOR_SUBCMD_DO_ACS.
 */
enum unisoc_nl80211_vendor_attr_acs_offload {
	UNISOC_VENDOR_ATTR_ACS_CHANNEL_INVALID = 0,
	UNISOC_VENDOR_ATTR_ACS_PRIMARY_CHANNEL = 1,
	UNISOC_VENDOR_ATTR_ACS_SECONDARY_CHANNEL = 2,
	UNISOC_VENDOR_ATTR_ACS_HW_MODE = 3,
	UNISOC_VENDOR_ATTR_ACS_HT_ENABLED = 4,
	UNISOC_VENDOR_ATTR_ACS_HT40_ENABLED = 5,
	UNISOC_VENDOR_ATTR_ACS_VHT_ENABLED = 6,
	UNISOC_VENDOR_ATTR_ACS_CHWIDTH = 7,
	UNISOC_VENDOR_ATTR_ACS_CH_LIST = 8,
	UNISOC_VENDOR_ATTR_ACS_VHT_SEG0_CENTER_CHANNEL = 9,
	UNISOC_VENDOR_ATTR_ACS_VHT_SEG1_CENTER_CHANNEL = 10,
	UNISOC_VENDOR_ATTR_ACS_FREQ_LIST = 11,
	UNISOC_VENDOR_ATTR_ACS_PRIMARY_FREQUENCY = 12,
	UNISOC_VENDOR_ATTR_ACS_SECONDARY_FREQUENCY = 13,
	UNISOC_VENDOR_ATTR_ACS_VHT_SEG0_CENTER_FREQUENCY = 14,
	UNISOC_VENDOR_ATTR_ACS_VHT_SEG1_CENTER_FREQUENCY = 15,
	UNISOC_VENDOR_ATTR_ACS_EDMG_ENABLED = 16,
	UNISOC_VENDOR_ATTR_ACS_EDMG_CHANNEL = 17,
	UNISOC_VENDOR_ATTR_ACS_PUNCTURE_BITMAP = 18,
	UNISOC_VENDOR_ATTR_ACS_EHT_ENABLED = 19,
	UNISOC_VENDOR_ATTR_ACS_LAST_SCAN_AGEOUT_TIME = 20,
	UNISOC_VENDOR_ATTR_ACS_LINK_ID = 21,
	UNISOC_VENDOR_ATTR_ACS_EXCLUDE_6GHZ_NON_PSC_PRIMARY = 22,

	/* keep last */
	UNISOC_VENDOR_ATTR_ACS_AFTER_LAST,
	UNISOC_VENDOR_ATTR_ACS_MAX =
	UNISOC_VENDOR_ATTR_ACS_AFTER_LAST - 1
};

enum unisoc_vendor_attr {
	UNISOC_VENDOR_ATTR_INVALID = 0,
	UNISOC_VENDOR_ATTR_TD_POLICY = 5,
	UNISOC_VENDOR_ATTR_FEATURE_FLAGS = 7,
	/* keep last */
	UNISOC_VENDOR_ATTR_AFTER_LAST,
	UNISOC_VENDOR_ATTR_MAX	= UNISOC_VENDOR_ATTR_AFTER_LAST - 1,
};

enum unisoc_vendor_attr_get_preferred_freq_list {
	UNISOC_VENDOR_ATTR_GET_PREFERRED_FREQ_LIST_INVALID,
	/* A 32-unsigned value; the interface type/mode for which the preferred
	 * frequency list is requested (see enum iface_type for possible
	 * values); used in GET_PREFERRED_FREQ_LIST command from user-space to
	 * kernel and in the kernel response back to user-space.
	 */
	UNISOC_VENDOR_ATTR_GET_PREFERRED_FREQ_LIST_IFACE_TYPE,
	/* An array of 32-unsigned values; values are frequency (MHz); sent
	 * from kernel space to user space.
	 */
	UNISOC_VENDOR_ATTR_GET_PREFERRED_FREQ_LIST,
	/* An array of nested values as per enum unisoc_vendor_attr_pcl
	 * attribute. Each element contains frequency (MHz), weight, and flag
	 * bit mask indicating how the frequency should be used in P2P
	 * negotiation; sent from kernel space to user space.
	 */
	UNISOC_VENDOR_ATTR_GET_PREFERRED_FREQ_LIST_WEIGHED_PCL,
	/* keep last */
	UNISOC_VENDOR_ATTR_GET_PREFERRED_FREQ_LIST_AFTER_LAST,
	UNISOC_VENDOR_ATTR_GET_PREFERRED_FREQ_LIST_MAX =
	UNISOC_VENDOR_ATTR_GET_PREFERRED_FREQ_LIST_AFTER_LAST - 1
};

/**
 * unisoc_vendor_attr_pcl: Represents attributes for
 * preferred channel list (PCL). These attributes are sent as part of
 * UNISOC_VENDOR_ATTR_EXTERNAL_ACS_EVENT_PCL and
 * UNISOC_NL80211_VENDOR_SUBCMD_GET_PREFERRED_FREQ_LIST.
 */
enum unisoc_vendor_attr_pcl {
	UNISOC_VENDOR_ATTR_PCL_INVALID = 0,

	/* Channel number (u8) */
	UNISOC_VENDOR_ATTR_PCL_CHANNEL = 1,
	/* Channel weightage (u8) */
	UNISOC_VENDOR_ATTR_PCL_WEIGHT = 2,
	/* Channel frequency (u32) in MHz */
	UNISOC_VENDOR_ATTR_PCL_FREQ = 3,
	/* Channel flags (u32)
	 * bit 0 set: channel to be used for GO role,
	 * bit 1 set: channel to be used on CLI role,
	 * bit 2 set: channel must be considered for operating channel
	 *                 selection & peer chosen operating channel should be
	 *                 one of the channels with this flag set,
	 * bit 3 set: channel should be excluded in GO negotiation
	 */
	UNISOC_VENDOR_ATTR_PCL_FLAG = 4,

	/* Keep last */
	UNISOC_VENDOR_ATTR_PCL_LAST,
	UNISOC_VENDOR_ATTR_PCL_MAX = UNISOC_VENDOR_ATTR_PCL_LAST - 1
};

enum unisoc_iface_type {
	UNISOC_IFACE_TYPE_STA,
	UNISOC_IFACE_TYPE_AP,
	UNISOC_IFACE_TYPE_P2P_CLIENT,
	UNISOC_IFACE_TYPE_P2P_GO,
	UNISOC_IFACE_TYPE_IBSS,
	UNISOC_IFACE_TYPE_TDLS,
};

/**
 * enum unisoc_vendor_features - Vendor driver/firmware feature flags
 *
 * @UNISOC_VENDOR_FEATURE_KEY_MGMT_OFFLOAD: Device supports key management offload,
 *     a mechanism where the station's firmware does the exchange with the AP to
 *     establish the temporal keys after roaming, rather than having the user
 *     space wpa_supplicant do it.
 * @UNISOC_VENDOR_FEATURE_SUPPORT_HW_MODE_ANY: Device supports automatic band
 *     selection based on channel selection results.
 * @UNISOC_VENDOR_FEATURE_RSN_OVERRIDE_STA: Flag indicates that the driver/firmware
 *     supports RSNE/RSNXE overriding in STA mode. Supplicant should use RSN
 *     overriding elements use only when the driver indicates this feature flag.
 *     For BSS selection offload to the driver case, the driver shall strip/modify
 *     the RSN Selection element indicated in connect request elements or add the element
 *     if none was provided based on the BSS selected by the driver
 */
enum unisoc_vendor_features {
	UNISOC_VENDOR_FEATURE_KEY_MGMT_OFFLOAD = 0,
	UNISOC_VENDOR_FEATURE_SUPPORT_HW_MODE_ANY = 1,
	UNISOC_VENDOR_FEATURE_RSN_OVERRIDE_STA = 25,
	/* keep last */
	UNISOC_VENDOR_FEATURE_LAST,
	UNISOC_VENDOR_FEATURE_MAX = UNISOC_VENDOR_FEATURE_LAST - 1
};

/**
 * enum unisoc_connect_ext_features - Feature flags
 *
 * @UNISOC_CONNECT_EXT_FEATURE_RSNO: This indicates supplicant support for RSN overriding.
 * The driver/firmware shall enable RSN overriding in the (re)association attempts only
 * if this flag is indicated.
 */
enum unisoc_connect_ext_features {
	UNISOC_CONNECT_EXT_FEATURE_RSNO = 0,
	/* keep last */
	UNISOC_CONNECT_EXT_FEATURE_LAST,
	UNISOC_CONNECT_EXT_FEATURE_MAX = UNISOC_CONNECT_EXT_FEATURE_LAST -1
};

/**
 * enum unisoc_vendor_attr_connect_ext: Attributes used by vendor command
 * UNISOC_NL80211_VENDOR_SUBCMD_CONNECT_EXT
 *
 * @UNISOC_VENDOR_ATTR_CONNECT_EXT_FEATURES: a byte array by bit index with the first
 * byte being the least significant one and the last one being the most significant one
 * @UNISOC_VENDOR_ATTR_CONNECT_EXT_ALLOWED_BSSIDS: indicate allowed BSSIDs for association.
 * This configuration stays in effect only for the current connection request and for the
 * next connect request if there is no connection currently
 */
enum unisoc_vendor_attr_connect_ext {
	UNISOC_VENDOR_ATTR_CONNECT_EXT_INVALID = 0,
	UNISOC_VENDOR_ATTR_CONNECT_EXT_FEATURES = 1,
	UNISOC_VENDOR_ATTR_CONNECT_EXT_ALLOWED_BSSIDS = 2,

	/* keep last */
	UNISOC_VENDOR_ATTR_CONNECT_EXT_LAST,
	UNISOC_VENDOR_ATTR_CONNECT_EXT_MAX = UNISOC_VENDOR_ATTR_CONNECT_EXT_LAST - 1,
};

#endif /* UNISOC_VENDOR_H */
