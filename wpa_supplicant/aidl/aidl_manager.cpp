/*
 * WPA Supplicant - Manager for Aidl interface objects
 * Copyright (c) 2021, Google Inc. All rights reserved.
 *
 * This software may be distributed under the terms of the BSD license.
 * See README for more details.
 */

#include <algorithm>
#include <cctype>
#include <cmath>
#include <functional>
#include <iostream>
#include <regex>

#include "aidl_manager.h"
#include "misc_utils.h"
#include <android/binder_process.h>
#include <android/binder_manager.h>
#include <aidl/android/hardware/wifi/supplicant/IpVersion.h>
#ifdef MAINLINE_SUPPLICANT
#include <aidl/android/system/wifi/mainline_supplicant/NanBandIndex.h>
#else
#include <aidl/android/hardware/wifi/supplicant/NanBandIndex.h>
#endif
#include <cutils/properties.h>
#ifdef CONFIG_PR
#include "src/common/proximity_ranging.h"
#endif

extern "C" {
#include "scan.h"
#include "src/eap_common/eap_sim_common.h"
#include "list.h"
#include "src/drivers/driver.h"
#include "src/drivers/nl80211_copy.h"
#ifdef CONFIG_NAN
#include "src/nan/nan_i.h"
#include "src/nan/nan.h"
#endif
}

namespace {

constexpr uint8_t kWfdDeviceInfoLen = 6;
constexpr uint8_t kWfdR2DeviceInfoLen = 2;
// GSM-AUTH:<RAND1>:<RAND2>[:<RAND3>]
constexpr char kGsmAuthRegex2[] = "GSM-AUTH:([0-9a-f]+):([0-9a-f]+)";
constexpr char kGsmAuthRegex3[] =
	"GSM-AUTH:([0-9a-f]+):([0-9a-f]+):([0-9a-f]+)";
// UMTS-AUTH:<RAND>:<AUTN>
constexpr char kUmtsAuthRegex[] = "UMTS-AUTH:([0-9a-f]+):([0-9a-f]+)";
constexpr size_t kGsmRandLenBytes = GSM_RAND_LEN;
constexpr size_t kUmtsRandLenBytes = EAP_AKA_RAND_LEN;
constexpr size_t kUmtsAutnLenBytes = EAP_AKA_AUTN_LEN;
constexpr size_t kNiraNonceLenBytes = 8;
constexpr size_t kNiraTagLenBytes = 8;
constexpr size_t kNikLenBytes = 16;
constexpr size_t kNpkLenBytes = 32;
constexpr size_t kPmkidLenBytes = 16;
const std::vector<uint8_t> kZeroBssid = {0, 0, 0, 0, 0, 0};
int32_t aidl_service_version = 0;
int32_t aidl_client_version = 0;

using aidl::android::hardware::wifi::supplicant::ConnectionCapabilities;
using aidl::android::hardware::wifi::supplicant::GsmRand;
using aidl::android::hardware::wifi::supplicant::KeyMgmtMask;
using aidl::android::hardware::wifi::supplicant::LegacyMode;
using aidl::android::hardware::wifi::supplicant::WifiChannelWidthInMhz;
using aidl::android::hardware::wifi::supplicant::WifiTechnology;
using aidl::android::hardware::wifi::supplicant::SupplicantWifiRttController;
using ContinuousRangingStatusCode =
	aidl::android::hardware::wifi::supplicant::
		ISupplicantWifiRttControllerEventCallback::
		ContinuousRangingStatusCode;
using ContinuousRangingTerminateReasonCode =
	aidl::android::hardware::wifi::supplicant::
		ISupplicantWifiRttControllerEventCallback::
		ContinuousRangingTerminateReasonCode;
using RttResult =
	aidl::android::hardware::wifi::supplicant::RttResult;
using aidl::android::hardware::wifi::supplicant::RttType;
using aidl::android::hardware::wifi::supplicant::RttBw;
using aidl::android::hardware::wifi::supplicant::WifiInformationElement;

/**
 * Check if the provided |wpa_supplicant| structure represents a P2P iface or
 * not.
 */
constexpr bool isP2pIface(const struct wpa_supplicant *wpa_s)
{
	return wpa_s->global->p2p_init_wpa_s == wpa_s;
}

constexpr bool isNanIface(const struct wpa_supplicant *wpa_s)
{
	return wpa_s->nan_mgmt;
}

/**
 * Creates a unique key for the network using the provided |ifname| and
 * |network_id| to be used in the internal map of |ISupplicantNetwork| objects.
 * This is of the form |ifname|_|network_id|. For ex: "wlan0_1".
 *
 * @param ifname Name of the corresponding interface.
 * @param network_id ID of the corresponding network.
 */
const std::string getNetworkObjectMapKey(
	const std::string &ifname, int network_id)
{
	return ifname + "_" + std::to_string(network_id);
}

/**
 * Add callback to the corresponding list after linking to death on the
 * corresponding aidl object reference.
 */
template <class CallbackType>
int registerForDeathAndAddCallbackAidlObjectToList(
	AIBinder_DeathRecipient* death_notifier,
	const std::shared_ptr<CallbackType> &callback,
	std::vector<std::shared_ptr<CallbackType>> &callback_list)
{
	if (!death_notifier || !callback) {
		wpa_printf(
			MSG_ERROR,
			"Unable to store callback, since "
			"death notifier or callback is null");
		return 1;
	}

	binder_status_t status = AIBinder_linkToDeath(callback->asBinder().get(),
			death_notifier, nullptr /* cookie */);
	if (status != STATUS_OK) {
		wpa_printf(
			MSG_ERROR,
			"Error registering for death notification for "
			"supplicant callback object");
		return 1;
	}
	callback_list.push_back(callback);
	if (aidl_client_version == 0) {
		callback->getInterfaceVersion(&aidl_client_version);
		wpa_printf(MSG_INFO, "AIDL client version: %d", aidl_client_version);
	}
	return 0;
}

#ifdef MAINLINE_SUPPLICANT
// The ISupplicantNanIfaceEventCallback does not have the getInterfaceVersion API,
// so we cannot reuse the above general template of
// registerForDeathAndAddCallbackAidlObjectToList.
template <>
int registerForDeathAndAddCallbackAidlObjectToList<NanIface::ISupplicantNanIfaceEventCallback>(
	AIBinder_DeathRecipient* death_notifier,
	const std::shared_ptr<NanIface::ISupplicantNanIfaceEventCallback> &callback,
	std::vector<std::shared_ptr<NanIface::ISupplicantNanIfaceEventCallback>> &callback_list)
{
	binder_status_t status = AIBinder_linkToDeath(callback->asBinder().get(),
			death_notifier, nullptr /* cookie */);
	if (status != STATUS_OK) {
		wpa_printf(
			MSG_ERROR,
			"Error registering for death notification for "
			"supplicant callback object");
		return 1;
	}
	callback_list.push_back(callback);
	// ISupplicantNanIfaceEventCallback does not have getInterfaceVersion.
	return 0;
}
#endif

template <class ObjectType>
int addAidlObjectToMap(
	const std::string &key, const std::shared_ptr<ObjectType> &object,
	std::map<const std::string, std::shared_ptr<ObjectType>> &object_map)
{
	// Return failure if we already have an object for that |key|.
	if (object_map.find(key) != object_map.end())
		return 1;
	object_map[key] = object;
	if (!object_map[key].get())
		return 1;
	return 0;
}

template <class ObjectType>
int removeAidlObjectFromMap(
	const std::string &key,
	std::map<const std::string, std::shared_ptr<ObjectType>> &object_map)
{
	// Return failure if we dont have an object for that |key|.
	const auto &object_iter = object_map.find(key);
	if (object_iter == object_map.end())
		return 1;
	object_iter->second->invalidate();
	object_map.erase(object_iter);
	return 0;
}

template <class CallbackType>
int addIfaceCallbackAidlObjectToMap(
	AIBinder_DeathRecipient* death_notifier,
	const std::string &ifname, const std::shared_ptr<CallbackType> &callback,
	std::map<const std::string, std::vector<std::shared_ptr<CallbackType>>>
	&callbacks_map)
{
	if (ifname.empty())
		return 1;

	auto iface_callback_map_iter = callbacks_map.find(ifname);
	if (iface_callback_map_iter == callbacks_map.end())
		return 1;
	auto &iface_callback_list = iface_callback_map_iter->second;

	// Register for death notification before we add it to our list.
	return registerForDeathAndAddCallbackAidlObjectToList<CallbackType>(
		death_notifier, callback, iface_callback_list);
}

template <class CallbackType>
int addNetworkCallbackAidlObjectToMap(
	AIBinder_DeathRecipient* death_notifier,
	const std::string &ifname, int network_id,
	const std::shared_ptr<CallbackType> &callback,
	std::map<const std::string, std::vector<std::shared_ptr<CallbackType>>>
	&callbacks_map)
{
	if (ifname.empty() || network_id < 0)
		return 1;

	// Generate the key to be used to lookup the network.
	const std::string network_key =
		getNetworkObjectMapKey(ifname, network_id);
	auto network_callback_map_iter = callbacks_map.find(network_key);
	if (network_callback_map_iter == callbacks_map.end())
		return 1;
	auto &network_callback_list = network_callback_map_iter->second;

	// Register for death notification before we add it to our list.
	return registerForDeathAndAddCallbackAidlObjectToList<CallbackType>(
		death_notifier, callback, network_callback_list);
}

template <class CallbackType>
int addWifiRttControllerEventCallbackAidlObjectToMap(
	AIBinder_DeathRecipient* death_notifier,
	const std::string &ifname, const std::shared_ptr<CallbackType> &callback,
	std::map<const std::string, std::vector<std::shared_ptr<CallbackType>>>
	&callbacks_map)
{
	if (ifname.empty())
		return 1;

	auto rtt_callback_map_iter = callbacks_map.find(ifname);
	if (rtt_callback_map_iter == callbacks_map.end())
		return 1;
	auto &rtt_callback_list = rtt_callback_map_iter->second;

	// Register for death notification before we add it to our list.
	return registerForDeathAndAddCallbackAidlObjectToList<CallbackType>(
		death_notifier, callback, rtt_callback_list);
}

template <class CallbackType>
int removeAllIfaceCallbackAidlObjectsFromMap(
	AIBinder_DeathRecipient* death_notifier,
	const std::string &ifname,
	std::map<const std::string, std::vector<std::shared_ptr<CallbackType>>>
	&callbacks_map)
{
	auto iface_callback_map_iter = callbacks_map.find(ifname);
	if (iface_callback_map_iter == callbacks_map.end())
		return 1;
	const auto &iface_callback_list = iface_callback_map_iter->second;
	for (const auto &callback : iface_callback_list) {
		binder_status_t status = AIBinder_linkToDeath(callback->asBinder().get(),
				death_notifier, nullptr /* cookie */);
		if (status != STATUS_OK) {
			wpa_printf(
				MSG_ERROR,
				"Error deregistering for death notification for "
				"iface callback object");
		}
	}
	callbacks_map.erase(iface_callback_map_iter);
	return 0;
}

template <class CallbackType>
int removeAllNetworkCallbackAidlObjectsFromMap(
	AIBinder_DeathRecipient* death_notifier,
	const std::string &network_key,
	std::map<const std::string, std::vector<std::shared_ptr<CallbackType>>>
	&callbacks_map)
{
	auto network_callback_map_iter = callbacks_map.find(network_key);
	if (network_callback_map_iter == callbacks_map.end())
		return 1;
	const auto &network_callback_list = network_callback_map_iter->second;
	for (const auto &callback : network_callback_list) {
		binder_status_t status = AIBinder_linkToDeath(callback->asBinder().get(),
				death_notifier, nullptr /* cookie */);
		if (status != STATUS_OK) {
			wpa_printf(
				MSG_ERROR,
				"Error deregistering for death "
				"notification for "
				"network callback object");
		}
	}
	callbacks_map.erase(network_callback_map_iter);
	return 0;
}

template <class CallbackType>
int removeAllWifiRttControllerEventCallbackAidlObjectsFromMap(
	AIBinder_DeathRecipient* death_notifier,
	const std::string &ifname,
	std::map<const std::string, std::vector<std::shared_ptr<CallbackType>>>
	&callbacks_map)
{
	auto rtt_callback_map_iter = callbacks_map.find(ifname);
	if (rtt_callback_map_iter == callbacks_map.end())
		return 1;
	const auto &rtt_callback_list = rtt_callback_map_iter->second;
	for (const auto &callback : rtt_callback_list) {
		binder_status_t status = AIBinder_linkToDeath(callback->asBinder().get(),
				death_notifier, nullptr /* cookie */);
		if (status != STATUS_OK) {
			wpa_printf(
				MSG_ERROR,
				"Error deregistering for death notification for "
				"rtt callback object");
		}
	}
	callbacks_map.erase(rtt_callback_map_iter);
	return 0;
}

template <class CallbackType>
void removeIfaceCallbackAidlObjectFromMap(
	const std::string &ifname, const std::shared_ptr<CallbackType> &callback,
	std::map<const std::string, std::vector<std::shared_ptr<CallbackType>>>
	&callbacks_map)
{
	if (ifname.empty())
		return;

	auto iface_callback_map_iter = callbacks_map.find(ifname);
	if (iface_callback_map_iter == callbacks_map.end())
		return;

	auto &iface_callback_list = iface_callback_map_iter->second;
	iface_callback_list.erase(
		std::remove(
		iface_callback_list.begin(), iface_callback_list.end(),
		callback),
		iface_callback_list.end());
}

template <class CallbackType>
void removeNetworkCallbackAidlObjectFromMap(
	const std::string &ifname, int network_id,
	const std::shared_ptr<CallbackType> &callback,
	std::map<const std::string, std::vector<std::shared_ptr<CallbackType>>>
	&callbacks_map)
{
	if (ifname.empty() || network_id < 0)
		return;

	// Generate the key to be used to lookup the network.
	const std::string network_key =
		getNetworkObjectMapKey(ifname, network_id);

	auto network_callback_map_iter = callbacks_map.find(network_key);
	if (network_callback_map_iter == callbacks_map.end())
		return;

	auto &network_callback_list = network_callback_map_iter->second;
	network_callback_list.erase(
		std::remove(
		network_callback_list.begin(), network_callback_list.end(),
		callback),
		network_callback_list.end());
}

template <class CallbackType>
void callWithEachIfaceCallback(
	const std::string &ifname,
	const std::function<ndk::ScopedAStatus(std::shared_ptr<CallbackType>)> &method,
	const std::map<const std::string, std::vector<std::shared_ptr<CallbackType>>>
	&callbacks_map)
{
	if (ifname.empty())
		return;

	auto iface_callback_map_iter = callbacks_map.find(ifname);
	if (iface_callback_map_iter == callbacks_map.end())
		return;
	const auto &iface_callback_list = iface_callback_map_iter->second;
	for (const auto &callback : iface_callback_list) {
		if (!method(callback).isOk()) {
			wpa_printf(
				MSG_ERROR, "Failed to invoke AIDL iface callback");
		}
	}
}

template <class CallbackType>
void callWithEachNetworkCallback(
	const std::string &ifname, int network_id,
	const std::function<
	ndk::ScopedAStatus(std::shared_ptr<CallbackType>)> &method,
	const std::map<const std::string, std::vector<std::shared_ptr<CallbackType>>>
	&callbacks_map)
{
	if (ifname.empty() || network_id < 0)
		return;

	// Generate the key to be used to lookup the network.
	const std::string network_key =
		getNetworkObjectMapKey(ifname, network_id);
	auto network_callback_map_iter = callbacks_map.find(network_key);
	if (network_callback_map_iter == callbacks_map.end())
		return;
	const auto &network_callback_list = network_callback_map_iter->second;
	for (const auto &callback : network_callback_list) {
		if (!method(callback).isOk()) {
			wpa_printf(
				MSG_ERROR,
				"Failed to invoke AIDL network callback");
		}
	}
}

template <class CallbackType>
void callWithEachWifiRttControllerCallback(
	const std::string &ifname,
	const std::function<ndk::ScopedAStatus(std::shared_ptr<CallbackType>)> &method,
	const std::map<const std::string, std::vector<std::shared_ptr<CallbackType>>>
	&callbacks_map)
{
	if (ifname.empty())
		return;

	auto rtt_callback_map_iter = callbacks_map.find(ifname);
	if (rtt_callback_map_iter == callbacks_map.end())
		return;
	const auto &rtt_callback_list = rtt_callback_map_iter->second;
	for (const auto &callback : rtt_callback_list) {
		if (!method(callback).isOk()) {
			wpa_printf(
				MSG_ERROR, "Failed to invoke AIDL Rtt callback");
		}
	}
}

int parseGsmAuthNetworkRequest(
	const std::string &params_str,
	std::vector<GsmRand> *out_rands)
{
	std::smatch matches;
	std::regex params_gsm_regex2(kGsmAuthRegex2);
	std::regex params_gsm_regex3(kGsmAuthRegex3);
	if (!std::regex_match(params_str, matches, params_gsm_regex3) &&
		!std::regex_match(params_str, matches, params_gsm_regex2)) {
		return 1;
	}
	for (uint32_t i = 1; i < matches.size(); i++) {
		GsmRand rand;
		rand.data = std::vector<uint8_t>(kGsmRandLenBytes);
		const auto &match = matches[i];
		WPA_ASSERT(match.size() >= 2 * rand.data.size());
		if (hexstr2bin(match.str().c_str(), rand.data.data(), rand.data.size())) {
			wpa_printf(MSG_ERROR, "Failed to parse GSM auth params");
			return 1;
		}
		out_rands->push_back(rand);
	}
	return 0;
}

int parseUmtsAuthNetworkRequest(
	const std::string &params_str,
	std::vector<uint8_t> *out_rand,
	std::vector<uint8_t> *out_autn)
{
	std::smatch matches;
	std::regex params_umts_regex(kUmtsAuthRegex);
	if (!std::regex_match(params_str, matches, params_umts_regex)) {
		return 1;
	}
	WPA_ASSERT(matches[1].size() >= 2 * out_rand->size());
	if (hexstr2bin(
		matches[1].str().c_str(), out_rand->data(), out_rand->size())) {
		wpa_printf(MSG_ERROR, "Failed to parse UMTS auth params");
		return 1;
	}
	WPA_ASSERT(matches[2].size() >= 2 * out_autn->size());
	if (hexstr2bin(
		matches[2].str().c_str(), out_autn->data(), out_autn->size())) {
		wpa_printf(MSG_ERROR, "Failed to parse UMTS auth params");
		return 1;
	}
	return 0;
}

inline std::vector<uint8_t> byteArrToVec(const uint8_t* arr, int len) {
	return std::vector<uint8_t>{arr, arr + len};
}

inline std::vector<uint8_t> macAddrToVec(const uint8_t* mac_addr) {
	return byteArrToVec(mac_addr, ETH_ALEN);
}

inline std::array<uint8_t, ETH_ALEN> macAddrToArray(const uint8_t* mac_addr) {
	std::array<uint8_t, ETH_ALEN> arr;
	std::copy(mac_addr, mac_addr + ETH_ALEN, std::begin(arr));
	return arr;
}

RttResult::RttStatus convertRttResultStatusToAidl(u32 status)
{
	if (status == NL80211_PMSR_STATUS_SUCCESS)
		return RttResult::RttStatus::SUCCESS;
	return RttResult::RttStatus::FAILURE;
}

RttBw convertNl80211BwToAidl(u32 band_width)
{
	switch (band_width) {
	case NL80211_CHAN_WIDTH_20:
		return RttBw::BW_20MHZ;
	case NL80211_CHAN_WIDTH_40:
		return RttBw::BW_40MHZ;
	case NL80211_CHAN_WIDTH_80:
		return RttBw::BW_80MHZ;
	case NL80211_CHAN_WIDTH_80P80:
	case NL80211_CHAN_WIDTH_160:
		return RttBw::BW_160MHZ;
	default:
		return RttBw::BW_20MHZ;
	}
}

// Raw pointer to the global structure maintained by the core.
// Declared here to be accessible to onDeath()
struct wpa_global *wpa_global_;

void onDeath(void* cookie) {
	wpa_printf(MSG_ERROR, "Client died. Terminating...");
	wpa_supplicant_terminate_proc(wpa_global_);
}

}  // namespace

namespace aidl {
namespace android {
namespace hardware {
namespace wifi {
namespace supplicant {

AidlManager *AidlManager::instance_ = NULL;

AidlManager *AidlManager::getInstance()
{
	if (!instance_)
		instance_ = new AidlManager();
	return instance_;
}

void AidlManager::destroyInstance()
{
	if (instance_)
		delete instance_;
	instance_ = NULL;
}

/**
 * Check that the AIDL service is running at least the expected version.
 * Use to avoid the case where the AIDL interface version
 * is greater than the version implemented by the service.
 */
int32_t AidlManager::isAidlServiceVersionAtLeast(int32_t expected_version)
{
	return expected_version <= aidl_service_version;
}

int32_t AidlManager::isAidlClientVersionAtLeast(int32_t expected_version)
{
	return expected_version <= aidl_client_version;
}

int32_t AidlManager::areAidlServiceAndClientAtLeastVersion(int32_t expected_version)
{
#ifdef MAINLINE_SUPPLICANT
	/**
	 * The mainline supplicant does not have interface version,
	 * so we only check the client version.
	 */
	return isAidlClientVersionAtLeast(expected_version);
#else
	return isAidlServiceVersionAtLeast(expected_version)
		&& isAidlClientVersionAtLeast(expected_version);
#endif
}

#ifdef MAINLINE_SUPPLICANT

int AidlManager::registerAidlService(struct wpa_global *global)
{
	wpa_printf(MSG_INFO, "Registering the mainline supplicant as a lazy service");
	std::string service_name = "wifi_mainline_supplicant";
	std::shared_ptr<MainlineSupplicant> service
		= ndk::SharedRefBase::make<MainlineSupplicant>(global);
	wpa_global_ = global;
	if (__builtin_available(android __ANDROID_API_V__, *)) {
	int status =
	AServiceManager_registerLazyService(service->asBinder().get(), service_name.c_str());
	if (status != EX_NONE) {
	wpa_printf(MSG_ERROR, "Registration failed with status %d", status);
	return 1;
	}
	// Initialize the death notifier.
		initializeDeathNotifier();
	return 0;
	}
	return 1;
}

#else

int AidlManager::registerAidlService(struct wpa_global *global)
{
	// Create the main aidl service object and register it.
	wpa_printf(MSG_INFO, "Registering the vendor AIDL supplicant");
	supplicant_object_ = ndk::SharedRefBase::make<Supplicant>(global);
	if (!supplicant_object_->getInterfaceVersion(&aidl_service_version).isOk()) {
		aidl_service_version = Supplicant::version;
	}
	wpa_printf(MSG_INFO, "AIDL Interface version: %d", aidl_service_version);
	wpa_global_ = global;
	std::string instance = std::string() + Supplicant::descriptor + "/default";
	if (AServiceManager_addService(supplicant_object_->asBinder().get(),
			instance.c_str()) != STATUS_OK)
	{
		return 1;
	}

	// Initialize the death notifier.
	initializeDeathNotifier();
	return 0;
}

#endif

void AidlManager::initializeDeathNotifier() {
	death_notifier_ = AIBinder_DeathRecipient_new(onDeath);
}

void AidlManager::deinitializeDeathNotifier() {
	if (death_notifier_) {
		AIBinder_DeathRecipient_delete(death_notifier_);
	}
}

/**
 * Register an interface to aidl manager.
 *
 * @param wpa_s |wpa_supplicant| struct corresponding to the interface.
 *
 * @return 0 on success, 1 on failure.
 */
int AidlManager::registerInterface(struct wpa_supplicant *wpa_s)
{
	if (!wpa_s)
		return 1;

#ifdef MAINLINE_SUPPLICANT
	if (isNanIface(wpa_s)) {
		if (addAidlObjectToMap<NanIface>(
			wpa_s->ifname,
			ndk::SharedRefBase::make<NanIface>(wpa_s->global, wpa_s->ifname),
			nan_iface_object_map_)) {
			wpa_printf(
				MSG_ERROR,
				"Failed to register NAN interface with AIDL "
				"control: %s",
				wpa_s->ifname);
			return 1;
		}
		nan_iface_callbacks_map_[wpa_s->ifname] =
			std::vector<std::shared_ptr<NanIface::ISupplicantNanIfaceEventCallback>>();
		return 0;
	}
#endif

	if (isP2pIface(wpa_s)) {
		if (addAidlObjectToMap<P2pIface>(
			wpa_s->ifname,
			ndk::SharedRefBase::make<P2pIface>(wpa_s->global, wpa_s->ifname),
			p2p_iface_object_map_)) {
			wpa_printf(
				MSG_ERROR,
				"Failed to register P2P interface with AIDL "
				"control: %s",
				wpa_s->ifname);
			return 1;
		}
		p2p_iface_callbacks_map_[wpa_s->ifname] =
			std::vector<std::shared_ptr<ISupplicantP2pIfaceCallback>>();
	} else {
		if (addAidlObjectToMap<StaIface>(
			wpa_s->ifname,
			ndk::SharedRefBase::make<StaIface>(wpa_s->global, wpa_s->ifname),
			sta_iface_object_map_)) {
			wpa_printf(
				MSG_ERROR,
				"Failed to register STA interface with AIDL "
				"control: %s",
				wpa_s->ifname);
			return 1;
		}
		sta_iface_callbacks_map_[wpa_s->ifname] =
			std::vector<std::shared_ptr<ISupplicantStaIfaceCallback>>();
		wifi_rtt_controller_callbacks_map_[wpa_s->ifname] =
			std::vector<std::shared_ptr<ISupplicantWifiRttControllerEventCallback>>();
		// Turn on Android specific customizations for STA interfaces
		// here!
		//
		// Turn on scan mac randomization only if driver supports.
		if (wpa_s->mac_addr_rand_supported & MAC_ADDR_RAND_SCAN) {
			if (wpas_mac_addr_rand_scan_set(
				wpa_s, MAC_ADDR_RAND_SCAN, nullptr, nullptr)) {
				wpa_printf(
					MSG_ERROR,
					"Failed to enable scan mac randomization");
			}
		}

		// Enable randomized source MAC address for GAS/ANQP
		// Set the lifetime to 0, guarantees a unique address for each GAS
		// session
		wpa_s->conf->gas_rand_mac_addr = WPAS_MAC_ADDR_STYLE_RANDOM;
		wpa_s->conf->gas_rand_addr_lifetime = 0;
	}

	// Invoke the |onInterfaceCreated| method on all registered callbacks.
	callWithEachSupplicantCallback(std::bind(
		&ISupplicantCallback::onInterfaceCreated, std::placeholders::_1,
		misc_utils::charBufToString(wpa_s->ifname)));
	return 0;
}

bool AidlManager::removeWifiRttControllerIfRegistered(struct wpa_supplicant *wpa_s)
{
	if (!wpa_s) {
		return 1;
	}
	// Remove the RTT controller object and unregister its event callback,
	// if they were previously created and registered via |ISupplicant.createRttController| and
	// |ISupplicantWifiRttController|ISupplicant.registerEventCallback|
	bool is_object_removed = removeAidlObjectFromMap(wpa_s->ifname, wifi_rtt_controller_object_map_);
	if (!is_object_removed) {
		wpa_printf(
			MSG_INFO,
			"Removed RTT controller object from AIDL "
			"interface: %s",
			wpa_s->ifname);
		is_object_removed = removeAllWifiRttControllerEventCallbackAidlObjectsFromMap(
			death_notifier_, wpa_s->ifname, wifi_rtt_controller_callbacks_map_);
		wpa_printf(MSG_INFO, "removeWifiRttControllerEventCallbackAidlObject: %s on interface: %s",
			is_object_removed == 0 ? "succeeded" : "failed",
			wpa_s->ifname);
	}
	return is_object_removed;
}

/**
 * Unregister an interface from aidl manager.
 *
 * @param wpa_s |wpa_supplicant| struct corresponding to the interface.
 *
 * @return 0 on success, 1 on failure.
 */
int AidlManager::unregisterInterface(struct wpa_supplicant *wpa_s)
{
	if (!wpa_s)
		return 1;

	bool success = removeWifiRttControllerIfRegistered(wpa_s);
	// Check if this interface is present in P2P map first, else check in
	// STA and NAN map.
	// Note: We can't use isP2pIface() here because interface
	// pointers (wpa_s->global->p2p_init_wpa_s == wpa_s) used by the helper
	// function is cleared by the core before notifying the AIDL interface.
	success = !removeAidlObjectFromMap(wpa_s->ifname, p2p_iface_object_map_);
	if (success) {  // assumed to be P2P
		success = !removeAllIfaceCallbackAidlObjectsFromMap(
			death_notifier_, wpa_s->ifname, p2p_iface_callbacks_map_);
	} else if ((success = !removeAidlObjectFromMap(wpa_s->ifname, sta_iface_object_map_))) {
		success = !removeAllIfaceCallbackAidlObjectsFromMap(
			death_notifier_, wpa_s->ifname, sta_iface_callbacks_map_);
	}
#ifdef MAINLINE_SUPPLICANT
	else if ((success = !removeAidlObjectFromMap(wpa_s->ifname, nan_iface_object_map_))) {
		success = !removeAllIfaceCallbackAidlObjectsFromMap(
			death_notifier_, wpa_s->ifname, nan_iface_callbacks_map_);
	}
#endif
	// Failed to remove from callback map or also object map
	if (!success) {
		wpa_printf(
			MSG_ERROR,
			"Failed to unregister interface '%s' with AIDL control "
			"(success: %d)",
			wpa_s->ifname, success);
		return 1;
	}

	// Invoke the |onInterfaceRemoved| method on all registered callbacks.
	callWithEachSupplicantCallback(std::bind(
		&ISupplicantCallback::onInterfaceRemoved, std::placeholders::_1,
		misc_utils::charBufToString(wpa_s->ifname)));
	return 0;
}

/**
 * Register a network to aidl manager.
 *
 * @param wpa_s |wpa_supplicant| struct corresponding to the interface on which
 * the network is added.
 * @param ssid |wpa_ssid| struct corresponding to the network being added.
 *
 * @return 0 on success, 1 on failure.
 */
int AidlManager::registerNetwork(
	struct wpa_supplicant *wpa_s, struct wpa_ssid *ssid)
{
	if (!wpa_s || !ssid)
		return 1;

	// Generate the key to be used to lookup the network.
	const std::string network_key =
		getNetworkObjectMapKey(wpa_s->ifname, ssid->id);

	if (isP2pIface(wpa_s)) {
		if (addAidlObjectToMap<P2pNetwork>(
			network_key,
			ndk::SharedRefBase::make<P2pNetwork>(wpa_s->global, wpa_s->ifname, ssid->id),
			p2p_network_object_map_)) {
			wpa_printf(
				MSG_ERROR,
				"Failed to register P2P network with AIDL "
				"control: %d",
				ssid->id);
			return 1;
		}
	} else {
		if (addAidlObjectToMap<StaNetwork>(
			network_key,
			ndk::SharedRefBase::make<StaNetwork>(wpa_s->global, wpa_s->ifname, ssid->id),
			sta_network_object_map_)) {
			wpa_printf(
				MSG_ERROR,
				"Failed to register STA network with AIDL "
				"control: %d",
				ssid->id);
			return 1;
		}
		sta_network_callbacks_map_[network_key] =
			std::vector<std::shared_ptr<ISupplicantStaNetworkCallback>>();
		// Invoke the |onNetworkAdded| method on all registered
		// callbacks.
		callWithEachStaIfaceCallback(
			misc_utils::charBufToString(wpa_s->ifname),
			std::bind(
			&ISupplicantStaIfaceCallback::onNetworkAdded,
			std::placeholders::_1, ssid->id));
	}
	return 0;
}

/**
 * Unregister a network from aidl manager.
 *
 * @param wpa_s |wpa_supplicant| struct corresponding to the interface on which
 * the network is added.
 * @param ssid |wpa_ssid| struct corresponding to the network being added.
 *
 * @return 0 on success, 1 on failure.
 */
int AidlManager::unregisterNetwork(
	struct wpa_supplicant *wpa_s, struct wpa_ssid *ssid)
{
	if (!wpa_s || !ssid)
		return 1;

	// Generate the key to be used to lookup the network.
	const std::string network_key =
		getNetworkObjectMapKey(wpa_s->ifname, ssid->id);

	if (isP2pIface(wpa_s)) {
		if (removeAidlObjectFromMap(
			network_key, p2p_network_object_map_)) {
			wpa_printf(
				MSG_ERROR,
				"Failed to unregister P2P network with AIDL "
				"control: %d",
				ssid->id);
			return 1;
		}
	} else {
		if (removeAidlObjectFromMap(
			network_key, sta_network_object_map_)) {
			wpa_printf(
				MSG_ERROR,
				"Failed to unregister STA network with AIDL "
				"control: %d",
				ssid->id);
			return 1;
		}
		if (removeAllNetworkCallbackAidlObjectsFromMap(
			death_notifier_, network_key, sta_network_callbacks_map_)) {
			return 1;
		}

		// Invoke the |onNetworkRemoved| method on all registered
		// callbacks.
		callWithEachStaIfaceCallback(
			misc_utils::charBufToString(wpa_s->ifname),
			std::bind(
			&ISupplicantStaIfaceCallback::onNetworkRemoved,
			std::placeholders::_1, ssid->id));
	}
	return 0;
}

// Some of the undefined AKMs in AIDL (Mostly extension AKMs like FT AKMs)
// are mapped to the main AKM. This is for the framework to map the AKM to
// correct security type.
KeyMgmtMask convertSupplicantSelectedKeyMgmtForConnectionToAidl(int key_mgmt)
{
	switch (key_mgmt) {
		case WPA_KEY_MGMT_IEEE8021X:
			return KeyMgmtMask::WPA_EAP;
		case WPA_KEY_MGMT_PSK:
			return KeyMgmtMask::WPA_PSK;
		case WPA_KEY_MGMT_NONE:
			return KeyMgmtMask::NONE;
		case WPA_KEY_MGMT_IEEE8021X_NO_WPA:
			return KeyMgmtMask::IEEE8021X;
		case WPA_KEY_MGMT_FT_IEEE8021X:
			return KeyMgmtMask::FT_EAP;
		case WPA_KEY_MGMT_FT_PSK:
			return KeyMgmtMask::FT_PSK;
		case WPA_KEY_MGMT_IEEE8021X_SHA256:
			return KeyMgmtMask::WPA_EAP_SHA256;
		case WPA_KEY_MGMT_PSK_SHA256:
			return KeyMgmtMask::WPA_PSK_SHA256;
		case WPA_KEY_MGMT_SAE:
		case WPA_KEY_MGMT_FT_SAE:
		case WPA_KEY_MGMT_SAE_EXT_KEY:
		case WPA_KEY_MGMT_FT_SAE_EXT_KEY:
			return KeyMgmtMask::SAE;
		case WPA_KEY_MGMT_WAPI_PSK:
			return KeyMgmtMask::WAPI_PSK;
		case WPA_KEY_MGMT_WAPI_CERT:
			return KeyMgmtMask::WAPI_CERT;
		case WPA_KEY_MGMT_IEEE8021X_SUITE_B_192:
		case WPA_KEY_MGMT_FT_IEEE8021X_SHA384:
			return KeyMgmtMask::SUITE_B_192;
		case WPA_KEY_MGMT_FILS_SHA256:
		case WPA_KEY_MGMT_FT_FILS_SHA256:
			return KeyMgmtMask::FILS_SHA256;
		case WPA_KEY_MGMT_FILS_SHA384:
		case WPA_KEY_MGMT_FT_FILS_SHA384:
			return KeyMgmtMask::FILS_SHA384;
		case WPA_KEY_MGMT_OWE:
			return KeyMgmtMask::OWE;
		case WPA_KEY_MGMT_DPP:
			return KeyMgmtMask::DPP;
		default:
			wpa_printf(MSG_INFO, "Unable to convert supplicant key_mgmt 0x%x to AIDL",
					key_mgmt);
			return (KeyMgmtMask) key_mgmt;
	}
}

/**
 * Notify all listeners about any state changes on a particular interface.
 *
 * @param wpa_s |wpa_supplicant| struct corresponding to the interface on which
 * the state change event occured.
 */
int AidlManager::notifyStateChange(struct wpa_supplicant *wpa_s)
{
	if (!wpa_s)
		return 1;

	if (sta_iface_object_map_.find(wpa_s->ifname) ==
		sta_iface_object_map_.end())
		return 1;

	// Invoke the |onStateChanged| method on all registered callbacks.
	SupplicantStateChangeData aidl_state_change_data = {};
	aidl_state_change_data.id = UINT32_MAX;
	aidl_state_change_data.newState = static_cast<StaIfaceCallbackState>(wpa_s->wpa_state);

	if (wpa_s->current_ssid) {
		aidl_state_change_data.id = wpa_s->current_ssid->id;
		std::vector<uint8_t> aidl_ssid(
			wpa_s->current_ssid->ssid,
			wpa_s->current_ssid->ssid + wpa_s->current_ssid->ssid_len);
		aidl_state_change_data.ssid = aidl_ssid;
		wpa_printf(MSG_INFO, "assoc key_mgmt 0x%x network key_mgmt 0x%x",
			wpa_s->key_mgmt, wpa_s->current_ssid->key_mgmt);
	}
	std::array<uint8_t, ETH_ALEN> aidl_bssid;
	// wpa_supplicant sets the |pending_bssid| field when it starts a
	// connection. Only after association state does it update the |bssid|
	// field. So, in the AIDL callback send the appropriate bssid.
	if (wpa_s->wpa_state <= WPA_ASSOCIATED) {
		u8 bssid[ETH_ALEN];

		// In the WPA_ASSOCIATED state, |wpa_s->pending_bssid| may not
		// have the correct value in following cases:
		// 1. If the BSS selection logic is offloaded to the driver,
		//    driver may choose a different BSSID than
		//    |wpa_s->pending_bssid| for the association during the
		//    initial connection.
		// 2. In the case of driver triggered roaming,
		//    |wpa_s->pending_bssid| will be zero because the
		//    wpa_supplicant was in connected state.
		//
		// To address above cases, retrieve the associated BSSID
		// information from the driver and provide it through the AIDL
		// callback.
		// NOTE: |wpa_s->bssid| is not updated with the associated BSSID
		// at this point because notifyStateChange() is invoked during
		// the transition to the WPA_ASSOCIATED state.
		if (wpa_s->wpa_state == WPA_ASSOCIATED &&
		    wpa_drv_get_bssid(wpa_s, bssid) == 0) {
			aidl_bssid = macAddrToArray(bssid);
		} else {
			aidl_bssid = macAddrToArray(wpa_s->pending_bssid);
		}
	} else {
		aidl_bssid = macAddrToArray(wpa_s->bssid);
	}
	aidl_state_change_data.bssid = aidl_bssid;

	aidl_state_change_data.filsHlpSent =
		(wpa_auth_alg_fils(wpa_s->auth_alg) &&
		 !dl_list_empty(&wpa_s->fils_hlp_req) &&
		 (wpa_s->wpa_state == WPA_COMPLETED)) ? true : false;
	if (wpa_s->wpa_state >= WPA_ASSOCIATED) {
		// wpa_supplicant sets the frequency on receiving the EVENT_ASSOC.
		aidl_state_change_data.frequencyMhz = wpa_s->assoc_freq;
		// The key_mgmt is selected prior to sending the connect command
		// to driver. But in case of CROSS-AKM Connection/Roaming, the
		// key_mgmt is updated with the one from association IE. So the
		// selected key_mgmt is accurate only after moving to
		// associated state.
		aidl_state_change_data.keyMgmtMask =
			convertSupplicantSelectedKeyMgmtForConnectionToAidl(wpa_s->key_mgmt);
	}

	// Invoke the |onStateChanged| method on all registered callbacks.
	std::function<
		ndk::ScopedAStatus(std::shared_ptr<ISupplicantStaIfaceCallback>)>
		func = std::bind(
			&ISupplicantStaIfaceCallback::onSupplicantStateChanged,
			std::placeholders::_1,
			aidl_state_change_data);
	callWithEachStaIfaceCallback(
		misc_utils::charBufToString(wpa_s->ifname), func);
	return 0;
}

/**
 * Notify all listeners about a request on a particular network.
 *
 * @param wpa_s |wpa_supplicant| struct corresponding to the interface on which
 * the network is present.
 * @param ssid |wpa_ssid| struct corresponding to the network.
 * @param type type of request.
 * @param param addition params associated with the request.
 */
int AidlManager::notifyNetworkRequest(
	struct wpa_supplicant *wpa_s, struct wpa_ssid *ssid, int type,
	const char *param)
{
	if (!wpa_s || !ssid)
		return 1;

	const std::string network_key =
		getNetworkObjectMapKey(wpa_s->ifname, ssid->id);
	if (sta_network_object_map_.find(network_key) ==
		sta_network_object_map_.end())
		return 1;

	if (type == WPA_CTRL_REQ_EAP_IDENTITY) {
		callWithEachStaNetworkCallback(
			misc_utils::charBufToString(wpa_s->ifname),
			ssid->id,
			std::bind(
			&ISupplicantStaNetworkCallback::
				onNetworkEapIdentityRequest,
			std::placeholders::_1));
		return 0;
	}
	if (type == WPA_CTRL_REQ_SIM) {
		std::vector<GsmRand> gsm_rands;
		std::vector<uint8_t> umts_rand = std::vector<uint8_t>(16);
		std::vector<uint8_t> umts_autn = std::vector<uint8_t>(16);
		if (!parseGsmAuthNetworkRequest(param, &gsm_rands)) {
			NetworkRequestEapSimGsmAuthParams aidl_params;
			aidl_params.rands = gsm_rands;
			callWithEachStaNetworkCallback(
				misc_utils::charBufToString(wpa_s->ifname),
				ssid->id,
				std::bind(
				&ISupplicantStaNetworkCallback::
					onNetworkEapSimGsmAuthRequest,
				std::placeholders::_1, aidl_params));
			return 0;
		}
		if (!parseUmtsAuthNetworkRequest(
			param, &umts_rand, &umts_autn)) {
			NetworkRequestEapSimUmtsAuthParams aidl_params;
			aidl_params.rand = umts_rand;
			aidl_params.autn = umts_autn;
			callWithEachStaNetworkCallback(
				misc_utils::charBufToString(wpa_s->ifname),
				ssid->id,
				std::bind(
				&ISupplicantStaNetworkCallback::
					onNetworkEapSimUmtsAuthRequest,
				std::placeholders::_1, aidl_params));
			return 0;
		}
	}
	return 1;
}

#ifdef CONFIG_INTERWORKING
/**
 * Notify that the AT_PERMANENT_ID_REQ is denied from eap_peer when the strict
 * conservative peer mode is enabled.
 *
 * @param wpa_s |wpa_supplicant| struct corresponding to the interface on which
 * the network is present.
*/
void AidlManager::notifyPermanentIdReqDenied(struct wpa_supplicant *wpa_s)
{
	if (!wpa_s->current_ssid) {
		wpa_printf(MSG_ERROR, "Current network NULL. Drop permanent_id_req_denied event!");
		return;
	}
	struct wpa_ssid *current_ssid = wpa_s->current_ssid;

	callWithEachStaNetworkCallback(
			misc_utils::charBufToString(wpa_s->ifname),
			current_ssid->id,
			std::bind(
			&ISupplicantStaNetworkCallback::
				onPermanentIdReqDenied,
			std::placeholders::_1));
}

/**
 * Notify all listeners about the end of an ANQP query.
 *
 * @param wpa_s |wpa_supplicant| struct corresponding to the interface.
 * @param bssid BSSID of the access point.
 * @param result Result of the operation ("SUCCESS" or "FAILURE").
 * @param anqp |wpa_bss_anqp| ANQP data fetched.
 */
void AidlManager::notifyAnqpQueryDone(
	struct wpa_supplicant *wpa_s, const u8 *bssid, const char *result,
	const struct wpa_bss_anqp *anqp)
{
	if (!wpa_s || !bssid || !result || !anqp)
		return;

	if (sta_iface_object_map_.find(wpa_s->ifname) ==
		sta_iface_object_map_.end())
		return;

	AnqpData aidl_anqp_data;
	Hs20AnqpData aidl_hs20_anqp_data;
	if (std::string(result) == "SUCCESS") {
		aidl_anqp_data.venueName =
			misc_utils::convertWpaBufToVector(anqp->venue_name);
		aidl_anqp_data.roamingConsortium =
			misc_utils::convertWpaBufToVector(anqp->roaming_consortium);
		aidl_anqp_data.ipAddrTypeAvailability =
			misc_utils::convertWpaBufToVector(
			anqp->ip_addr_type_availability);
		aidl_anqp_data.naiRealm =
			misc_utils::convertWpaBufToVector(anqp->nai_realm);
		aidl_anqp_data.anqp3gppCellularNetwork =
			misc_utils::convertWpaBufToVector(anqp->anqp_3gpp);
		aidl_anqp_data.domainName =
			misc_utils::convertWpaBufToVector(anqp->domain_name);

		struct wpa_bss_anqp_elem *elem;
		dl_list_for_each(elem, &anqp->anqp_elems, struct wpa_bss_anqp_elem,
				 list) {
			if (elem->infoid == ANQP_VENUE_URL && elem->protected_response) {
				aidl_anqp_data.venueUrl =
							misc_utils::convertWpaBufToVector(elem->payload);
				break;
			}
		}

#ifdef CONFIG_HS20
		aidl_hs20_anqp_data.operatorFriendlyName =
			misc_utils::convertWpaBufToVector(
			anqp->hs20_operator_friendly_name);
		aidl_hs20_anqp_data.wanMetrics =
			misc_utils::convertWpaBufToVector(anqp->hs20_wan_metrics);
		aidl_hs20_anqp_data.connectionCapability =
			misc_utils::convertWpaBufToVector(
			anqp->hs20_connection_capability);
		aidl_hs20_anqp_data.osuProvidersList =
			misc_utils::convertWpaBufToVector(NULL);
#else
		aidl_hs20_anqp_data.operatorFriendlyName =
			misc_utils::convertWpaBufToVector(NULL);
		aidl_hs20_anqp_data.wanMetrics =
			misc_utils::convertWpaBufToVector(NULL);
		aidl_hs20_anqp_data.connectionCapability =
			misc_utils::convertWpaBufToVector(NULL);
		aidl_hs20_anqp_data.osuProvidersList =
			misc_utils::convertWpaBufToVector(NULL);
#endif /* CONFIG_HS20 */
	}

	callWithEachStaIfaceCallback(
		misc_utils::charBufToString(wpa_s->ifname), std::bind(
				   &ISupplicantStaIfaceCallback::onAnqpQueryDone,
				   std::placeholders::_1, macAddrToVec(bssid), aidl_anqp_data,
				   aidl_hs20_anqp_data));
}
#endif /* CONFIG_INTERWORKING */

/**
 * Notify all listeners about the end of an HS20 icon query.
 *
 * @param wpa_s |wpa_supplicant| struct corresponding to the interface.
 * @param bssid BSSID of the access point.
 * @param file_name Name of the icon file.
 * @param image Raw bytes of the icon file.
 * @param image_length Size of the the icon file.
 */
void AidlManager::notifyHs20IconQueryDone(
	struct wpa_supplicant *wpa_s, const u8 *bssid, const char *file_name,
	const u8 *image, u32 image_length)
{
	if (!wpa_s || !bssid || !file_name || !image)
		return;

	if (sta_iface_object_map_.find(wpa_s->ifname) ==
		sta_iface_object_map_.end())
		return;

	callWithEachStaIfaceCallback(
		misc_utils::charBufToString(wpa_s->ifname),
		std::bind(
		&ISupplicantStaIfaceCallback::onHs20IconQueryDone,
		std::placeholders::_1, macAddrToVec(bssid), file_name,
		std::vector<uint8_t>(image, image + image_length)));
}

/**
 * Notify all listeners about the reception of HS20 subscription
 * remediation notification from the server.
 *
 * @param wpa_s |wpa_supplicant| struct corresponding to the interface.
 * @param url URL of the server.
 * @param osu_method OSU method (OMA_DM or SOAP_XML_SPP).
 */
void AidlManager::notifyHs20RxSubscriptionRemediation(
	struct wpa_supplicant *wpa_s, const char *url, u8 osu_method)
{
	if (!wpa_s || !url)
		return;

	if (sta_iface_object_map_.find(wpa_s->ifname) ==
		sta_iface_object_map_.end())
		return;

	OsuMethod aidl_osu_method;
	if (osu_method & 0x1) {
		aidl_osu_method = OsuMethod::OMA_DM;
	} else if (osu_method & 0x2) {
		aidl_osu_method = OsuMethod::SOAP_XML_SPP;
	}
	callWithEachStaIfaceCallback(
		misc_utils::charBufToString(wpa_s->ifname),
		std::bind(
		&ISupplicantStaIfaceCallback::onHs20SubscriptionRemediation,
		std::placeholders::_1, macAddrToVec(wpa_s->bssid), aidl_osu_method, url));
}

/**
 * Notify all listeners about the reception of HS20 imminent death
 * notification from the server.
 *
 * @param wpa_s |wpa_supplicant| struct corresponding to the interface.
 * @param code Death reason code sent from server.
 * @param reauth_delay Reauthentication delay in seconds sent from server.
 * @param url URL of the server containing the reason text.
 */
void AidlManager::notifyHs20RxDeauthImminentNotice(
	struct wpa_supplicant *wpa_s, u8 code, u16 reauth_delay, const char *url)
{
	if (!wpa_s)
		return;

	if (sta_iface_object_map_.find(wpa_s->ifname) ==
		sta_iface_object_map_.end())
		return;

	callWithEachStaIfaceCallback(
		misc_utils::charBufToString(wpa_s->ifname),
		std::bind(
		&ISupplicantStaIfaceCallback::onHs20DeauthImminentNotice,
		std::placeholders::_1, macAddrToVec(wpa_s->bssid), code,
		reauth_delay, misc_utils::charBufToString(url)));
}

/**
 * Notify all listeners about the reception of HS20 terms and conditions
 * acceptance notification from the server.
 *
 * @param wpa_s |wpa_supplicant| struct corresponding to the interface.
 * @param url URL of the T&C server.
 */
void AidlManager::notifyHs20RxTermsAndConditionsAcceptance(
	struct wpa_supplicant *wpa_s, const char *url)
{
	if (!wpa_s || !url)
		return;

	if (sta_iface_object_map_.find(wpa_s->ifname)
			== sta_iface_object_map_.end())
		return;

	callWithEachStaIfaceCallback(
		misc_utils::charBufToString(wpa_s->ifname),
		std::bind(
			&ISupplicantStaIfaceCallback
			::onHs20TermsAndConditionsAcceptanceRequestedNotification,
			std::placeholders::_1, macAddrToVec(wpa_s->bssid), url));
}

/**
 * Notify all listeners about the reason code for disconnection from the
 * currently connected network.
 *
 * @param wpa_s |wpa_supplicant| struct corresponding to the interface on which
 * the network is present.
 */
void AidlManager::notifyDisconnectReason(struct wpa_supplicant *wpa_s)
{
	if (!wpa_s)
		return;

	if (sta_iface_object_map_.find(wpa_s->ifname) ==
		sta_iface_object_map_.end())
		return;

	const u8 *bssid = wpa_s->bssid;
	if (is_zero_ether_addr(bssid)) {
		bssid = wpa_s->pending_bssid;
	}

	callWithEachStaIfaceCallback(
		misc_utils::charBufToString(wpa_s->ifname),
		std::bind(
		&ISupplicantStaIfaceCallback::onDisconnected,
		std::placeholders::_1, macAddrToVec(bssid), wpa_s->disconnect_reason < 0,
		static_cast<StaIfaceReasonCode>(
			abs(wpa_s->disconnect_reason))));
}

/**
 * Notify all listeners about association reject from the access point to which
 * we are attempting to connect.
 *
 * @param wpa_s |wpa_supplicant| struct corresponding to the interface on which
 * the network is present.
 * @param bssid bssid of AP that rejected the association.
 * @param timed_out flag to indicate failure is due to timeout
 * (auth, assoc, ...) rather than explicit rejection response from the AP.
 * @param assoc_resp_ie Association response IE.
 * @param assoc_resp_ie_len Association response IE length.
 */
void AidlManager::notifyAssocReject(struct wpa_supplicant *wpa_s,
	const u8 *bssid, u8 timed_out, const u8 *assoc_resp_ie, size_t assoc_resp_ie_len)
{
	std::string aidl_ifname = misc_utils::charBufToString(wpa_s->ifname);
#ifdef CONFIG_MBO
	struct wpa_bss *reject_bss;
#endif /* CONFIG_MBO */
	AssociationRejectionData aidl_assoc_reject_data{};

	if (!wpa_s)
		return;

	if (sta_iface_object_map_.find(wpa_s->ifname) ==
		sta_iface_object_map_.end())
		return;
	if (wpa_s->current_ssid) {
		aidl_assoc_reject_data.ssid = std::vector<uint8_t>(
			wpa_s->current_ssid->ssid,
			wpa_s->current_ssid->ssid + wpa_s->current_ssid->ssid_len);
	}
	aidl_assoc_reject_data.bssid = macAddrToVec(bssid);
	aidl_assoc_reject_data.statusCode = static_cast<StaIfaceStatusCode>(
						wpa_s->assoc_status_code);
	if (timed_out) {
		aidl_assoc_reject_data.timedOut = true;
	}
#ifdef CONFIG_MBO
	if (wpa_s->drv_flags & WPA_DRIVER_FLAGS_SME) {
		reject_bss = wpa_s->current_bss;
	} else {
		reject_bss = wpa_bss_get_bssid(wpa_s, bssid);
	}
	if (reject_bss && assoc_resp_ie && assoc_resp_ie_len > 0) {
		if (wpa_s->assoc_status_code ==
			WLAN_STATUS_DENIED_POOR_CHANNEL_CONDITIONS) {
			const u8 *rssi_rej;
			rssi_rej = mbo_get_attr_from_ies(
					assoc_resp_ie,
					assoc_resp_ie_len,
					OCE_ATTR_ID_RSSI_BASED_ASSOC_REJECT);
			if (rssi_rej && rssi_rej[1] == 2) {
				wpa_printf(MSG_INFO,
					   "OCE: RSSI-based association rejection from "
					   MACSTR " Delta RSSI: %u, Retry Delay: %u bss rssi: %d",
					   MAC2STR(reject_bss->bssid),
					   rssi_rej[2], rssi_rej[3], reject_bss->level);
				aidl_assoc_reject_data.isOceRssiBasedAssocRejectAttrPresent = true;
				aidl_assoc_reject_data.oceRssiBasedAssocRejectData.deltaRssi
						= rssi_rej[2];
				aidl_assoc_reject_data.oceRssiBasedAssocRejectData.retryDelayS
						= rssi_rej[3];
			}
		} else if (wpa_s->assoc_status_code == WLAN_STATUS_ASSOC_REJECTED_TEMPORARILY
			  || wpa_s->assoc_status_code == WLAN_STATUS_AP_UNABLE_TO_HANDLE_NEW_STA) {
			const u8 *assoc_disallowed;
			assoc_disallowed = mbo_get_attr_from_ies(
							assoc_resp_ie,
							assoc_resp_ie_len,
							MBO_ATTR_ID_ASSOC_DISALLOW);
			if (assoc_disallowed && assoc_disallowed[1] == 1) {
				wpa_printf(MSG_INFO,
					"MBO: association disallowed indication from "
					MACSTR " Reason: %d",
					MAC2STR(reject_bss->bssid),
					assoc_disallowed[2]);
				aidl_assoc_reject_data.isMboAssocDisallowedReasonCodePresent = true;
				aidl_assoc_reject_data.mboAssocDisallowedReason
					= static_cast<MboAssocDisallowedReasonCode>(assoc_disallowed[2]);
			}
		}
	}
#endif /* CONFIG_MBO */

	const std::function<
			ndk::ScopedAStatus(std::shared_ptr<ISupplicantStaIfaceCallback>)>
			func = std::bind(
			&ISupplicantStaIfaceCallback::onAssociationRejected,
			std::placeholders::_1, aidl_assoc_reject_data);
	callWithEachStaIfaceCallback(aidl_ifname, func);
}

void AidlManager::notifyAuthTimeout(struct wpa_supplicant *wpa_s)
{
	if (!wpa_s)
		return;

	const std::string ifname(wpa_s->ifname);
	if (sta_iface_object_map_.find(ifname) == sta_iface_object_map_.end())
		return;

	const u8 *bssid = wpa_s->bssid;
	if (is_zero_ether_addr(bssid)) {
		bssid = wpa_s->pending_bssid;
	}
	callWithEachStaIfaceCallback(
		misc_utils::charBufToString(wpa_s->ifname),
		std::bind(
		&ISupplicantStaIfaceCallback::onAuthenticationTimeout,
		std::placeholders::_1, macAddrToVec(bssid)));
}

void AidlManager::notifyBssidChanged(struct wpa_supplicant *wpa_s)
{
	if (!wpa_s)
		return;

	const std::string ifname(wpa_s->ifname);
	if (sta_iface_object_map_.find(ifname) == sta_iface_object_map_.end())
		return;

	// wpa_supplicant does not explicitly give us the reason for bssid
	// change, but we figure that out from what is set out of |wpa_s->bssid|
	// & |wpa_s->pending_bssid|.
	const u8 *bssid;
	BssidChangeReason reason;
	if (is_zero_ether_addr(wpa_s->bssid) &&
		!is_zero_ether_addr(wpa_s->pending_bssid)) {
		bssid = wpa_s->pending_bssid;
		reason = BssidChangeReason::ASSOC_START;
	} else if (
		!is_zero_ether_addr(wpa_s->bssid) &&
		is_zero_ether_addr(wpa_s->pending_bssid)) {
		bssid = wpa_s->bssid;
		reason = BssidChangeReason::ASSOC_COMPLETE;
	} else if (
		is_zero_ether_addr(wpa_s->bssid) &&
		is_zero_ether_addr(wpa_s->pending_bssid)) {
		bssid = wpa_s->pending_bssid;
		reason = BssidChangeReason::DISASSOC;
	} else {
		wpa_printf(MSG_ERROR, "Unknown bssid change reason");
		return;
	}

	callWithEachStaIfaceCallback(
		misc_utils::charBufToString(wpa_s->ifname), std::bind(
				   &ISupplicantStaIfaceCallback::onBssidChanged,
				   std::placeholders::_1, reason, macAddrToVec(bssid)));
}

void AidlManager::notifyWpsEventFail(
	struct wpa_supplicant *wpa_s, uint8_t *peer_macaddr, uint16_t config_error,
	uint16_t error_indication)
{
	if (!wpa_s || !peer_macaddr)
		return;

	if (sta_iface_object_map_.find(wpa_s->ifname) ==
		sta_iface_object_map_.end())
		return;

	callWithEachStaIfaceCallback(
		misc_utils::charBufToString(wpa_s->ifname),
		std::bind(
		&ISupplicantStaIfaceCallback::onWpsEventFail,
		std::placeholders::_1, macAddrToVec(peer_macaddr),
		static_cast<WpsConfigError>(
			config_error),
		static_cast<WpsErrorIndication>(
			error_indication)));
}

void AidlManager::notifyWpsEventSuccess(struct wpa_supplicant *wpa_s)
{
	if (!wpa_s)
		return;

	if (sta_iface_object_map_.find(wpa_s->ifname) ==
		sta_iface_object_map_.end())
		return;

	callWithEachStaIfaceCallback(
		misc_utils::charBufToString(wpa_s->ifname), std::bind(
				   &ISupplicantStaIfaceCallback::onWpsEventSuccess,
				   std::placeholders::_1));
}

void AidlManager::notifyWpsEventPbcOverlap(struct wpa_supplicant *wpa_s)
{
	if (!wpa_s)
		return;

	if (sta_iface_object_map_.find(wpa_s->ifname) ==
		sta_iface_object_map_.end())
		return;

	callWithEachStaIfaceCallback(
		misc_utils::charBufToString(wpa_s->ifname),
		std::bind(
		&ISupplicantStaIfaceCallback::onWpsEventPbcOverlap,
		std::placeholders::_1));
}

int32_t convertP2pPairingBootstrappingMethodsToAidl(u16 bootstrap_methods)
{
	int32_t pairingBootstrappingMethods = 0;

	if (bootstrap_methods & P2P_PBMA_OPPORTUNISTIC) {
		pairingBootstrappingMethods |=
			P2pPairingBootstrappingMethodMask::BOOTSTRAPPING_OPPORTUNISTIC;
	}
	if (bootstrap_methods & P2P_PBMA_PIN_CODE_DISPLAY) {
		pairingBootstrappingMethods |=
			P2pPairingBootstrappingMethodMask::BOOTSTRAPPING_DISPLAY_PINCODE;
	}
	if (bootstrap_methods & P2P_PBMA_PASSPHRASE_DISPLAY) {
		pairingBootstrappingMethods |=
			P2pPairingBootstrappingMethodMask::BOOTSTRAPPING_DISPLAY_PASSPHRASE;
	}
	if (bootstrap_methods & P2P_PBMA_PIN_CODE_KEYPAD) {
		pairingBootstrappingMethods |=
			P2pPairingBootstrappingMethodMask::BOOTSTRAPPING_KEYPAD_PINCODE;
	}
	if (bootstrap_methods & P2P_PBMA_PASSPHRASE_KEYPAD) {
		pairingBootstrappingMethods |=
			P2pPairingBootstrappingMethodMask::BOOTSTRAPPING_KEYPAD_PASSPHRASE;
	}

	return pairingBootstrappingMethods;
}
void AidlManager::notifyP2pDeviceFound(
	struct wpa_supplicant *wpa_s, const u8 *addr,
	const struct p2p_peer_info *info, const u8 *peer_wfd_device_info,
	u8 peer_wfd_device_info_len, const u8 *peer_wfd_r2_device_info,
	u8 peer_wfd_r2_device_info_len)
{
	if (!wpa_s || !addr || !info)
		return;

	if (p2p_iface_object_map_.find(wpa_s->ifname) ==
		p2p_iface_object_map_.end())
		return;

	std::vector<uint8_t> aidl_peer_wfd_device_info(kWfdDeviceInfoLen);
	if (peer_wfd_device_info) {
		if (peer_wfd_device_info_len != kWfdDeviceInfoLen) {
			wpa_printf(
				MSG_ERROR, "Unexpected WFD device info len: %d",
				peer_wfd_device_info_len);
		} else {
			os_memcpy(
				aidl_peer_wfd_device_info.data(),
				peer_wfd_device_info, kWfdDeviceInfoLen);
		}
	}

	std::vector<uint8_t> aidl_peer_wfd_r2_device_info;
	if (peer_wfd_r2_device_info) {
		if (peer_wfd_r2_device_info_len != kWfdR2DeviceInfoLen) {
			wpa_printf(
				MSG_ERROR, "Unexpected WFD R2 device info len: %d",
				peer_wfd_r2_device_info_len);
			return;
		} else {
			std::copy(peer_wfd_r2_device_info,
				peer_wfd_r2_device_info + peer_wfd_r2_device_info_len,
				std::back_inserter(aidl_peer_wfd_r2_device_info));
		}
	}

	std::vector<uint8_t> aidl_vendor_elems;
	if (NULL != info->vendor_elems && wpabuf_len(info->vendor_elems) > 0) {
		aidl_vendor_elems.reserve(wpabuf_len(info->vendor_elems));
		std::copy(wpabuf_head_u8(info->vendor_elems),
			wpabuf_head_u8(info->vendor_elems)
				+ wpabuf_len(info->vendor_elems),
			std::back_inserter(aidl_vendor_elems));
	}

	if (areAidlServiceAndClientAtLeastVersion(3)) {
		P2pDeviceFoundEventParams params;
		P2pDirInfo dirInfo;
		params.srcAddress = macAddrToArray(addr);
		params.p2pDeviceAddress = macAddrToArray(info->p2p_device_addr);
		params.primaryDeviceType = byteArrToVec(info->pri_dev_type, 8);
		params.deviceName = misc_utils::charBufToString(info->device_name);
		params.configMethods = info->config_methods;
		params.deviceCapabilities = info->dev_capab;
		params.groupCapabilities = info->group_capab;
		params.wfdDeviceInfo = aidl_peer_wfd_device_info;
		params.wfdR2DeviceInfo = aidl_peer_wfd_r2_device_info;
		params.vendorElemBytes = aidl_vendor_elems;
		if (areAidlServiceAndClientAtLeastVersion(4)) {
			params.pairingBootstrappingMethods = convertP2pPairingBootstrappingMethodsToAidl(
				info->pairing_config.bootstrap_methods);
			if (info->nonce_tag_valid) {
				dirInfo.cipherVersion =
					P2pDirInfo::CipherVersion::DIRA_CIPHER_VERSION_128_BIT;
				dirInfo.deviceInterfaceMacAddress = macAddrToArray(info->p2p_device_addr);
				dirInfo.nonce = byteArrToVec(info->nonce, DEVICE_IDENTITY_NONCE_LEN);
				dirInfo.dirTag = byteArrToVec(info->tag, DEVICE_IDENTITY_TAG_LEN);
				params.dirInfo = dirInfo;
			}
		}
		callWithEachP2pIfaceCallback(
			misc_utils::charBufToString(wpa_s->ifname),
			std::bind(
			&ISupplicantP2pIfaceCallback::onDeviceFoundWithParams,
			std::placeholders::_1, params));
	} else {
		// Use legacy callback if service or client interface version < 3
		const std::function<
			ndk::ScopedAStatus(std::shared_ptr<ISupplicantP2pIfaceCallback>)>
			func = std::bind(
			&ISupplicantP2pIfaceCallback::onDeviceFoundWithVendorElements,
			std::placeholders::_1, macAddrToVec(addr), macAddrToVec(info->p2p_device_addr),
			byteArrToVec(info->pri_dev_type, 8), misc_utils::charBufToString(info->device_name),
			static_cast<WpsConfigMethods>(info->config_methods),
			info->dev_capab, static_cast<P2pGroupCapabilityMask>(info->group_capab), aidl_peer_wfd_device_info,
			aidl_peer_wfd_r2_device_info, aidl_vendor_elems);
		callWithEachP2pIfaceCallback(wpa_s->ifname, func);
	}
}

void AidlManager::notifyP2pDeviceLost(
	struct wpa_supplicant *wpa_s, const u8 *p2p_device_addr)
{
	if (!wpa_s || !p2p_device_addr)
		return;

	if (p2p_iface_object_map_.find(wpa_s->ifname) ==
		p2p_iface_object_map_.end())
		return;

	callWithEachP2pIfaceCallback(
		misc_utils::charBufToString(wpa_s->ifname), std::bind(
				   &ISupplicantP2pIfaceCallback::onDeviceLost,
				   std::placeholders::_1, macAddrToVec(p2p_device_addr)));
}

void AidlManager::notifyP2pFindStopped(struct wpa_supplicant *wpa_s)
{
	if (!wpa_s)
		return;

	if (p2p_iface_object_map_.find(wpa_s->ifname) ==
		p2p_iface_object_map_.end())
		return;

	callWithEachP2pIfaceCallback(
		misc_utils::charBufToString(wpa_s->ifname), std::bind(
				   &ISupplicantP2pIfaceCallback::onFindStopped,
				   std::placeholders::_1));
}

void AidlManager::notifyP2pGoNegReq(
	struct wpa_supplicant *wpa_s, const u8 *src_addr, u16 dev_passwd_id,
	u8 /* go_intent */)
{
	if (!wpa_s || !src_addr)
		return;

	if (p2p_iface_object_map_.find(wpa_s->ifname) ==
		p2p_iface_object_map_.end())
		return;

	callWithEachP2pIfaceCallback(
		misc_utils::charBufToString(wpa_s->ifname),
		std::bind(
		&ISupplicantP2pIfaceCallback::onGoNegotiationRequest,
		std::placeholders::_1, macAddrToVec(src_addr),
		static_cast<WpsDevPasswordId>(
			dev_passwd_id)));
}

void AidlManager::notifyP2pGoNegCompleted(
	struct wpa_supplicant *wpa_s, const struct p2p_go_neg_results *res)
{
	if (!wpa_s || !res)
		return;

	if (p2p_iface_object_map_.find(wpa_s->ifname) ==
		p2p_iface_object_map_.end())
		return;

	callWithEachP2pIfaceCallback(
		misc_utils::charBufToString(wpa_s->ifname),
		std::bind(
		&ISupplicantP2pIfaceCallback::onGoNegotiationCompleted,
		std::placeholders::_1,
		static_cast<P2pStatusCode>(
			res->status)));
}

void AidlManager::notifyP2pGroupFormationFailure(
	struct wpa_supplicant *wpa_s, const char *reason)
{
	if (!wpa_s || !reason)
		return;

	if (p2p_iface_object_map_.find(wpa_s->ifname) ==
		p2p_iface_object_map_.end())
		return;

	callWithEachP2pIfaceCallback(
		misc_utils::charBufToString(wpa_s->ifname),
		std::bind(
		&ISupplicantP2pIfaceCallback::onGroupFormationFailure,
		std::placeholders::_1, reason));
}

uint32_t convertSupplicantKeyMgmtForP2pGroupConnectionToAidl(int supp_key_mgmt)
{
	uint32_t aidl_key_mgmt = 0;
	if (supp_key_mgmt & WPA_KEY_MGMT_PSK) {
		aidl_key_mgmt |= static_cast<uint32_t>(KeyMgmtMask::WPA_PSK);
	}
	if (supp_key_mgmt & WPA_KEY_MGMT_SAE) {
		aidl_key_mgmt |= static_cast<uint32_t>(KeyMgmtMask::SAE);
	}
	return aidl_key_mgmt;
}

WifiChannelWidthInMhz convertSupplicantChannelWidthToAidl(int channel_width)
{
	switch (channel_width) {
		case CHAN_WIDTH_20:
			return WifiChannelWidthInMhz::WIDTH_20;
		case CHAN_WIDTH_40:
			return WifiChannelWidthInMhz::WIDTH_40;
		case CHAN_WIDTH_80:
			return WifiChannelWidthInMhz::WIDTH_80;
		case CHAN_WIDTH_160:
			return WifiChannelWidthInMhz::WIDTH_160;
		case CHAN_WIDTH_80P80:
			return WifiChannelWidthInMhz::WIDTH_80P80;
		case CHAN_WIDTH_320:
			return WifiChannelWidthInMhz::WIDTH_320;
		default:
			return WifiChannelWidthInMhz::WIDTH_20;
	}
}

void AidlManager::notifyP2pGroupStarted(
	struct wpa_supplicant *wpa_group_s, const struct wpa_ssid *ssid,
	int persistent, int client, const u8 *ip)
{
	if (!wpa_group_s || !wpa_group_s->parent || !ssid)
		return;

	// For group notifications, need to use the parent iface for callbacks.
	struct wpa_supplicant *wpa_s = getTargetP2pIfaceForGroup(wpa_group_s);
	if (!wpa_s)
		return;

	uint32_t aidl_freq = wpa_group_s->current_bss
				 ? wpa_group_s->current_bss->freq
				 : wpa_group_s->assoc_freq;
	std::vector<uint8_t> aidl_psk(32);
	if (ssid->psk_set) {
		aidl_psk.assign(ssid->psk, ssid->psk + 32);
	}
	bool aidl_is_go = (client == 0 ? true : false);
	bool aidl_is_persistent = (persistent == 1 ? true : false);

	// notify the group device again to ensure the framework knowing this device.
	struct p2p_data *p2p = wpa_s->global->p2p;
	struct p2p_device *dev = p2p_get_device(p2p, wpa_group_s->go_dev_addr);
	if (NULL != dev) {
		wpa_printf(MSG_DEBUG, "P2P: Update GO device on group started.");
		p2p->cfg->dev_found(p2p->cfg->cb_ctx, wpa_group_s->go_dev_addr,
				&dev->info, !(dev->flags & P2P_DEV_REPORTED_ONCE));
		dev->flags |= P2P_DEV_REPORTED | P2P_DEV_REPORTED_ONCE;
	}

	P2pGroupStartedEventParams params;
	params.groupInterfaceName = misc_utils::charBufToString(wpa_group_s->ifname);
	params.isGroupOwner = aidl_is_go;
	params.ssid = byteArrToVec(ssid->ssid, ssid->ssid_len);
	params.frequencyMHz = aidl_freq;
	params.psk = aidl_psk;
	params.passphrase = misc_utils::charBufToString(ssid->passphrase);
	params.isPersistent = aidl_is_persistent;
	params.goDeviceAddress = macAddrToArray(wpa_group_s->go_dev_addr);
	params.goInterfaceAddress = aidl_is_go ? macAddrToArray(wpa_group_s->own_addr) :
			macAddrToArray(wpa_group_s->current_bss->bssid);
	if (NULL != ip && !aidl_is_go) {
		params.isP2pClientEapolIpAddressInfoPresent = true;
		os_memcpy(&params.p2pClientIpInfo.ipAddressClient, &ip[0], 4);
		os_memcpy(&params.p2pClientIpInfo.ipAddressMask, &ip[4], 4);
		os_memcpy(&params.p2pClientIpInfo.ipAddressGo, &ip[8], 4);

		wpa_printf(MSG_DEBUG, "P2P: IP Address allocated - CLI: 0x%x MASK: 0x%x GO: 0x%x",
			   params.p2pClientIpInfo.ipAddressClient,
			   params.p2pClientIpInfo.ipAddressMask,
			   params.p2pClientIpInfo.ipAddressGo);
	}
	if (areAidlServiceAndClientAtLeastVersion(4)) {
		params.keyMgmtMask = convertSupplicantKeyMgmtForP2pGroupConnectionToAidl(
			wpa_group_s->key_mgmt);
	}
	if (areAidlServiceAndClientAtLeastVersion(5) && !aidl_is_go) {
		ConnectionCapabilities capa;
		capa.legacyMode = LegacyMode::UNKNOWN;
		if (wpa_group_s->connection_eht) {
			capa.technology = WifiTechnology::EHT;
		} else if (wpa_group_s->connection_he) {
			capa.technology = WifiTechnology::HE;
		} else if (wpa_group_s->connection_vht) {
			capa.technology = WifiTechnology::VHT;
		} else if (wpa_group_s->connection_ht) {
			capa.technology = WifiTechnology::HT;
		} else {
			capa.technology = WifiTechnology::LEGACY;
			if (wpas_freq_to_band(aidl_freq) == BAND_2_4_GHZ) {
				capa.legacyMode = LegacyMode::G_MODE;
			} else {
				capa.legacyMode = LegacyMode::A_MODE;
			}
		}
		capa.channelBandwidth = static_cast<int32_t>(
				convertSupplicantChannelWidthToAidl(wpa_group_s->connection_channel_bandwidth));
		capa.maxNumberTxSpatialStreams = wpa_group_s->connection_max_nss_tx;
		capa.maxNumberRxSpatialStreams = wpa_group_s->connection_max_nss_rx;

		params.p2pClientConnectionCapabilities = capa;
	}
	callWithEachP2pIfaceCallback(
		misc_utils::charBufToString(wpa_s->ifname),
		std::bind(&ISupplicantP2pIfaceCallback::onGroupStartedWithParams,
		std::placeholders::_1, params));
}

void AidlManager::notifyP2pGroupRemoved(
	struct wpa_supplicant *wpa_group_s, const struct wpa_ssid *ssid,
	const char *role)
{
	if (!wpa_group_s || !wpa_group_s->parent || !ssid || !role)
		return;

	// For group notifications, need to use the parent iface for callbacks.
	struct wpa_supplicant *wpa_s = getTargetP2pIfaceForGroup(wpa_group_s);
	if (!wpa_s)
		return;

	bool aidl_is_go = (std::string(role) == "GO");

	callWithEachP2pIfaceCallback(
		misc_utils::charBufToString(wpa_s->ifname),
		std::bind(
		&ISupplicantP2pIfaceCallback::onGroupRemoved,
		std::placeholders::_1, misc_utils::charBufToString(wpa_group_s->ifname), aidl_is_go));
}

void AidlManager::notifyP2pInvitationReceived(
	struct wpa_supplicant *wpa_s, const u8 *sa, const u8 *go_dev_addr,
	const u8 *bssid, int id, int op_freq)
{
	if (!wpa_s || !sa || !go_dev_addr || !bssid)
		return;

	if (p2p_iface_object_map_.find(wpa_s->ifname) ==
		p2p_iface_object_map_.end())
		return;

	int aidl_network_id;
	if (id < 0) {
		aidl_network_id = UINT32_MAX;
	}
	aidl_network_id = id;

	callWithEachP2pIfaceCallback(
		misc_utils::charBufToString(wpa_s->ifname),
		std::bind(
		&ISupplicantP2pIfaceCallback::onInvitationReceived,
		std::placeholders::_1, macAddrToVec(sa), macAddrToVec(go_dev_addr),
		macAddrToVec(bssid), aidl_network_id, op_freq));
}

void AidlManager::notifyP2pInvitationResult(
	struct wpa_supplicant *wpa_s, int status, const u8 *bssid)
{
	if (!wpa_s)
		return;

	if (p2p_iface_object_map_.find(wpa_s->ifname) ==
		p2p_iface_object_map_.end())
		return;

	callWithEachP2pIfaceCallback(
		misc_utils::charBufToString(wpa_s->ifname),
		std::bind(
		&ISupplicantP2pIfaceCallback::onInvitationResult,
		std::placeholders::_1, bssid ? macAddrToVec(bssid) : kZeroBssid,
		static_cast<P2pStatusCode>(
			status)));
}

void AidlManager::notifyP2pProvisionDiscovery(
	struct wpa_supplicant *wpa_s, const u8 *dev_addr, int request,
	enum p2p_prov_disc_status status, u16 config_methods,
	unsigned int generated_pin, const char *group_ifname,
	u16 pairing_bootstrapping_method)
{
	if (!wpa_s || !dev_addr)
		return;

	if (p2p_iface_object_map_.find(wpa_s->ifname) ==
		p2p_iface_object_map_.end())
		return;

	int32_t aidl_pairing_bootstrapping_method = 0;
	if (pairing_bootstrapping_method > 0) {
		aidl_pairing_bootstrapping_method = convertP2pPairingBootstrappingMethodsToAidl(
			pairing_bootstrapping_method);
		if (aidl_pairing_bootstrapping_method == 0 || !areAidlServiceAndClientAtLeastVersion(4)) {
			wpa_printf(MSG_ERROR, "Drop pairing bootstrapping message - method %d",
				pairing_bootstrapping_method);
			return;
		}
	}

	std::string aidl_generated_pin;
	if (generated_pin > 0) {
		aidl_generated_pin =
			misc_utils::convertWpsPinToString(generated_pin);
	}
	bool aidl_is_request = (request == 1);

	if (areAidlServiceAndClientAtLeastVersion(3)) {
		P2pProvisionDiscoveryCompletedEventParams params;
		params.p2pDeviceAddress =  macAddrToArray(dev_addr);
		params.isRequest = aidl_is_request;
		params.status = static_cast<P2pProvDiscStatusCode>(status);
		params.configMethods = config_methods;
		params.generatedPin = aidl_generated_pin;
		if (areAidlServiceAndClientAtLeastVersion(4)) {
			params.pairingBootstrappingMethod = aidl_pairing_bootstrapping_method;
		}
		if (group_ifname != NULL) {
			params.groupInterfaceName = misc_utils::charBufToString(group_ifname);
		}
		callWithEachP2pIfaceCallback(
			misc_utils::charBufToString(wpa_s->ifname),
			std::bind(
			&ISupplicantP2pIfaceCallback::onProvisionDiscoveryCompletedEvent,
			std::placeholders::_1, params));
	} else {
		// Use legacy callback if service or client interface version < 3
		callWithEachP2pIfaceCallback(
			misc_utils::charBufToString(wpa_s->ifname),
			std::bind(
			&ISupplicantP2pIfaceCallback::onProvisionDiscoveryCompleted,
			std::placeholders::_1, macAddrToVec(dev_addr), aidl_is_request,
			static_cast<P2pProvDiscStatusCode>(status),
			static_cast<WpsConfigMethods>(config_methods), aidl_generated_pin));
	}
}

void AidlManager::notifyP2pSdResponse(
	struct wpa_supplicant *wpa_s, const u8 *sa, u16 update_indic,
	const u8 *tlvs, size_t tlvs_len)
{
	if (!wpa_s || !sa || !tlvs)
		return;

	if (p2p_iface_object_map_.find(wpa_s->ifname) ==
		p2p_iface_object_map_.end())
		return;

	callWithEachP2pIfaceCallback(
		misc_utils::charBufToString(wpa_s->ifname),
		std::bind(
		&ISupplicantP2pIfaceCallback::onServiceDiscoveryResponse,
		std::placeholders::_1, macAddrToVec(sa), update_indic,
		byteArrToVec(tlvs, tlvs_len)));
}

void AidlManager::notifyApStaAuthorized(
	struct wpa_supplicant *wpa_group_s, const u8 *sta, const u8 *p2p_dev_addr,
	const u8 *ip)
{
	if (!wpa_group_s || !wpa_group_s->parent || !sta)
		return;
	wpa_supplicant *wpa_s = getTargetP2pIfaceForGroup(wpa_group_s);
	if (!wpa_s)
		return;

	if (areAidlServiceAndClientAtLeastVersion(3)) {
		P2pPeerClientJoinedEventParams params;
		params.groupInterfaceName = misc_utils::charBufToString(wpa_group_s->ifname);
		params.clientInterfaceAddress = macAddrToArray(sta);
		params.clientDeviceAddress = p2p_dev_addr ?
				macAddrToArray(p2p_dev_addr) : macAddrToArray(kZeroBssid.data());
		int aidl_ip = 0;
		if (NULL != ip) {
			os_memcpy(&aidl_ip, &ip[0], 4);
		}
		params.clientIpAddress = aidl_ip;
		if (areAidlServiceAndClientAtLeastVersion(4)) {
			// TODO Fill the field when supplicant implementation is ready
			params.keyMgmtMask = 0;
		}
		if (areAidlServiceAndClientAtLeastVersion(5) && wpa_group_s->p2p_group) {
			struct p2p_member_connection_info info = {};
			ConnectionCapabilities capa;
			if (p2p_group_get_member_connection_info(wpa_group_s->p2p_group, sta, &info) < 0) {
				wpa_printf(MSG_ERROR, "p2p_group_get_member_connection_info failed!");
			} else {
				capa.legacyMode = LegacyMode::UNKNOWN;
				if (info.connection_eht) {
					capa.technology = WifiTechnology::EHT;
				} else if (info.connection_he) {
					capa.technology = WifiTechnology::HE;
				} else if (info.connection_vht) {
					capa.technology = WifiTechnology::VHT;
				} else if (info.connection_ht) {
					capa.technology = WifiTechnology::HT;
				} else {
					capa.technology = WifiTechnology::LEGACY;
					if (wpas_freq_to_band(p2p_group_get_freq(wpa_group_s->p2p_group)) == BAND_2_4_GHZ) {
						capa.legacyMode = LegacyMode::G_MODE;
					} else {
						capa.legacyMode = LegacyMode::A_MODE;
					}
				}
				capa.channelBandwidth = static_cast<int32_t>(
						convertSupplicantChannelWidthToAidl(info.connection_channel_bandwidth));
			}
			capa.maxNumberRxSpatialStreams = wpa_group_s->connection_max_nss_rx;
			capa.maxNumberTxSpatialStreams = wpa_group_s->connection_max_nss_tx;
			capa.apTidToLinkMapNegotiationSupported = wpa_group_s->ap_t2lm_negotiation_support;

			params.connectionCapabilities = capa;
		}
		callWithEachP2pIfaceCallback(
			misc_utils::charBufToString(wpa_s->ifname),
			std::bind(
			&ISupplicantP2pIfaceCallback::onPeerClientJoined,
			std::placeholders::_1, params));
	} else {
		// Use legacy callback if service or client interface version < 3
		callWithEachP2pIfaceCallback(
			misc_utils::charBufToString(wpa_s->ifname),
			std::bind(
			&ISupplicantP2pIfaceCallback::onStaAuthorized,
			std::placeholders::_1, macAddrToVec(sta),
			p2p_dev_addr ? macAddrToVec(p2p_dev_addr) : kZeroBssid));
	}
}

void AidlManager::notifyApStaDeauthorized(
	struct wpa_supplicant *wpa_group_s, const u8 *sta, const u8 *p2p_dev_addr)
{
	if (!wpa_group_s || !wpa_group_s->parent || !sta)
		return;
	wpa_supplicant *wpa_s = getTargetP2pIfaceForGroup(wpa_group_s);
	if (!wpa_s)
		return;

	if (areAidlServiceAndClientAtLeastVersion(3)) {
		P2pPeerClientDisconnectedEventParams params;
		params.groupInterfaceName = misc_utils::charBufToString(wpa_group_s->ifname);
		params.clientInterfaceAddress = macAddrToArray(sta);
		params.clientDeviceAddress = p2p_dev_addr ?
				macAddrToArray(p2p_dev_addr) : macAddrToArray(kZeroBssid.data());

		callWithEachP2pIfaceCallback(
			misc_utils::charBufToString(wpa_s->ifname),
			std::bind(
			&ISupplicantP2pIfaceCallback::onPeerClientDisconnected,
			std::placeholders::_1, params));
	} else {
		// Use legacy callback if service or client interface version < 3
		callWithEachP2pIfaceCallback(
			misc_utils::charBufToString(wpa_s->ifname),
			std::bind(
			&ISupplicantP2pIfaceCallback::onStaDeauthorized,
			std::placeholders::_1, macAddrToVec(sta),
			p2p_dev_addr ? macAddrToVec(p2p_dev_addr) : kZeroBssid));
	}
}

void AidlManager::notifyExtRadioWorkStart(
	struct wpa_supplicant *wpa_s, uint32_t id)
{
	if (!wpa_s)
		return;

	if (sta_iface_object_map_.find(wpa_s->ifname) ==
		sta_iface_object_map_.end())
		return;

	callWithEachStaIfaceCallback(
		misc_utils::charBufToString(wpa_s->ifname),
		std::bind(
		&ISupplicantStaIfaceCallback::onExtRadioWorkStart,
		std::placeholders::_1, id));
}

void AidlManager::notifyExtRadioWorkTimeout(
	struct wpa_supplicant *wpa_s, uint32_t id)
{
	if (!wpa_s)
		return;

	if (sta_iface_object_map_.find(wpa_s->ifname) ==
		sta_iface_object_map_.end())
		return;

	callWithEachStaIfaceCallback(
		misc_utils::charBufToString(wpa_s->ifname),
		std::bind(
		&ISupplicantStaIfaceCallback::onExtRadioWorkTimeout,
		std::placeholders::_1, id));
}

void AidlManager::notifyEapError(struct wpa_supplicant *wpa_s, int error_code)
{
	if (!wpa_s)
		return;

	callWithEachStaIfaceCallback(
		misc_utils::charBufToString(wpa_s->ifname),
		std::bind(
		&ISupplicantStaIfaceCallback::onEapFailure,
		std::placeholders::_1,
		macAddrToVec(wpa_s->bssid), error_code));
}

/**
 * Notify listener about a new DPP configuration received success event
 *
 * @param ifname Interface name
 * @param config Configuration object
 */
void AidlManager::notifyDppConfigReceived(struct wpa_supplicant *wpa_s,
		struct wpa_ssid *config, bool conn_status_requested)
{
	std::string aidl_ifname = misc_utils::charBufToString(wpa_s->ifname);
	DppConfigurationData aidl_dpp_config_data = {};

	if ((config->key_mgmt & WPA_KEY_MGMT_SAE) &&
			(wpa_s->drv_flags & WPA_DRIVER_FLAGS_SAE)) {
		aidl_dpp_config_data.securityAkm = DppAkm::SAE;
	} else if (config->key_mgmt & WPA_KEY_MGMT_PSK) {
		aidl_dpp_config_data.securityAkm = DppAkm::PSK;
	} else if (config->key_mgmt & WPA_KEY_MGMT_DPP) {
		aidl_dpp_config_data.securityAkm = DppAkm::DPP;
	} else {
		/* Unsupported AKM */
		wpa_printf(MSG_ERROR, "DPP: Error: Unsupported AKM 0x%X",
				config->key_mgmt);
		notifyDppFailure(wpa_s, DppFailureCode::NOT_SUPPORTED);
		return;
	}

	if (aidl_dpp_config_data.securityAkm == DppAkm::SAE)
		aidl_dpp_config_data.password = misc_utils::charBufToString(config->sae_password);
	else
		aidl_dpp_config_data.password = misc_utils::charBufToString(config->passphrase);

	aidl_dpp_config_data.psk = byteArrToVec(config->psk, 32);
	std::vector<uint8_t> aidl_ssid(
		config->ssid,
		config->ssid + config->ssid_len);
	aidl_dpp_config_data.ssid = aidl_ssid;

	if (aidl_dpp_config_data.securityAkm == DppAkm::DPP) {
		std::string connector_str = misc_utils::charBufToString(config->dpp_connector);
		aidl_dpp_config_data.dppConnectionKeys.connector
			= std::vector<uint8_t>(connector_str.begin(), connector_str.end());
		aidl_dpp_config_data.dppConnectionKeys.cSign
			= byteArrToVec(config->dpp_csign, config->dpp_csign_len);
		aidl_dpp_config_data.dppConnectionKeys.netAccessKey
			= byteArrToVec(config->dpp_netaccesskey, config->dpp_netaccesskey_len);
	}
	aidl_dpp_config_data.connStatusRequested = conn_status_requested;

	/* At this point, the network is already registered, notify about new
	 * received configuration
	 */
	callWithEachStaIfaceCallback(aidl_ifname,
			std::bind(
					&ISupplicantStaIfaceCallback::onDppConfigReceived,
					std::placeholders::_1, aidl_dpp_config_data));
}

/**
 * Notify listener about a DPP configuration sent success event
 *
 * @param ifname Interface name
 */
void AidlManager::notifyDppConfigSent(struct wpa_supplicant *wpa_s)
{
	std::string aidl_ifname = misc_utils::charBufToString(wpa_s->ifname);

	callWithEachStaIfaceCallback(aidl_ifname,
			std::bind(&ISupplicantStaIfaceCallback::onDppSuccessConfigSent,
					std::placeholders::_1));
}

DppStatusErrorCode convertSupplicantDppStatusErrorCodeToAidl(
	enum dpp_status_error code)
{
	switch (code) {
		case DPP_STATUS_OK:
			return DppStatusErrorCode::SUCCESS;
		case DPP_STATUS_NOT_COMPATIBLE:
			return DppStatusErrorCode::NOT_COMPATIBLE;
		case DPP_STATUS_AUTH_FAILURE:
			return DppStatusErrorCode::AUTH_FAILURE;
		case DPP_STATUS_UNWRAP_FAILURE:
			return DppStatusErrorCode::UNWRAP_FAILURE;
		case DPP_STATUS_BAD_GROUP:
			return DppStatusErrorCode::BAD_GROUP;
		case DPP_STATUS_CONFIGURE_FAILURE:
			return DppStatusErrorCode::CONFIGURE_FAILURE;
		case DPP_STATUS_RESPONSE_PENDING:
			return DppStatusErrorCode::RESPONSE_PENDING;
		case DPP_STATUS_INVALID_CONNECTOR:
			return DppStatusErrorCode::INVALID_CONNECTOR;
		case DPP_STATUS_CONFIG_REJECTED:
			return DppStatusErrorCode::CONFIG_REJECTED;
		case DPP_STATUS_NO_MATCH:
			return DppStatusErrorCode::NO_MATCH;
		case DPP_STATUS_NO_AP:
			return DppStatusErrorCode::NO_AP;
		case DPP_STATUS_CONFIGURE_PENDING:
			return DppStatusErrorCode::CONFIGURE_PENDING;
		case DPP_STATUS_CSR_NEEDED:
			return DppStatusErrorCode::CSR_NEEDED;
		case DPP_STATUS_CSR_BAD:
			return DppStatusErrorCode::CSR_BAD;
		case DPP_STATUS_NEW_KEY_NEEDED:
			return DppStatusErrorCode::NEW_KEY_NEEDED;
		default:
			return DppStatusErrorCode::UNKNOWN;
	}
}

void AidlManager::notifyDppConnectionStatusSent(struct wpa_supplicant *wpa_s,
		enum dpp_status_error result)
{
	std::string aidl_ifname = misc_utils::charBufToString(wpa_s->ifname);
	callWithEachStaIfaceCallback(aidl_ifname,
			std::bind(&ISupplicantStaIfaceCallback::onDppConnectionStatusResultSent,
					std::placeholders::_1,
					convertSupplicantDppStatusErrorCodeToAidl(result)));
}

/**
 * Notify listener about a DPP failure event
 *
 * @param ifname Interface name
 * @param code Status code
 */
void AidlManager::notifyDppFailure(struct wpa_supplicant *wpa_s,
		android::hardware::wifi::supplicant::DppFailureCode code) {
	notifyDppFailure(wpa_s, code, NULL, NULL, NULL, 0);
}

/**
 * Notify listener about a DPP failure event
 *
 * @param ifname Interface name
 * @param code Status code
 */
void AidlManager::notifyDppFailure(struct wpa_supplicant *wpa_s,
		DppFailureCode code, const char *ssid, const char *channel_list,
		unsigned short band_list[], int size) {
	std::string aidl_ifname = misc_utils::charBufToString(wpa_s->ifname);
	std::vector<char16_t> band_list_vec(band_list, band_list + size);

	callWithEachStaIfaceCallback(aidl_ifname,
			std::bind(&ISupplicantStaIfaceCallback::onDppFailure,
					std::placeholders::_1, code, misc_utils::charBufToString(ssid),
					misc_utils::charBufToString(channel_list), band_list_vec));
}

/**
 * Notify listener about a DPP progress event
 *
 * @param ifname Interface name
 * @param code Status code
 */
void AidlManager::notifyDppProgress(
		struct wpa_supplicant *wpa_s, DppProgressCode code) {
	std::string aidl_ifname = misc_utils::charBufToString(wpa_s->ifname);

	callWithEachStaIfaceCallback(aidl_ifname,
			std::bind(&ISupplicantStaIfaceCallback::onDppProgress,
					std::placeholders::_1, code));
}

/**
 * Notify listener about a DPP success event
 *
 * @param ifname Interface name
 * @param code Status code
 */
void AidlManager::notifyDppSuccess(struct wpa_supplicant *wpa_s, DppEventType code)
{
	std::string aidl_ifname = misc_utils::charBufToString(wpa_s->ifname);

	callWithEachStaIfaceCallback(aidl_ifname,
			std::bind(&ISupplicantStaIfaceCallback::onDppSuccess,
					std::placeholders::_1, code));
}

/**
 * Notify listener about a PMK cache added event
 *
 * @param ifname Interface name
 * @param entry PMK cache entry
 */
void AidlManager::notifyPmkCacheAdded(
	struct wpa_supplicant *wpa_s, struct rsn_pmksa_cache_entry *pmksa_entry)
{
	std::string aidl_ifname = misc_utils::charBufToString(wpa_s->ifname);

	PmkSaCacheData aidl_pmksa_data = {};
	aidl_pmksa_data.bssid = macAddrToArray(pmksa_entry->aa);
	// Serialize PmkCacheEntry into blob.
	std::stringstream ss(
		std::stringstream::in | std::stringstream::out | std::stringstream::binary);
	misc_utils::serializePmkCacheEntry(ss, pmksa_entry);
	std::vector<uint8_t> serializedEntry(
		std::istreambuf_iterator<char>(ss), {});
	aidl_pmksa_data.serializedEntry = serializedEntry;
	aidl_pmksa_data.expirationTimeInSec = pmksa_entry->expiration;
	if (areAidlServiceAndClientAtLeastVersion(4)) {
		aidl_pmksa_data.pmkid = byteArrToVec(pmksa_entry->pmkid, kPmkidLenBytes);
	}

	const std::function<
		ndk::ScopedAStatus(std::shared_ptr<ISupplicantStaIfaceCallback>)>
		func = std::bind(
		&ISupplicantStaIfaceCallback::onPmkSaCacheAdded,
		std::placeholders::_1, aidl_pmksa_data);
	callWithEachStaIfaceCallback(aidl_ifname, func);
}

#ifdef CONFIG_WNM
BssTmStatusCode convertSupplicantBssTmStatusToAidl(
	enum bss_trans_mgmt_status_code bss_tm_status)
{
	switch (bss_tm_status) {
		case WNM_BSS_TM_ACCEPT:
			return BssTmStatusCode::ACCEPT;
		case WNM_BSS_TM_REJECT_UNSPECIFIED:
			return BssTmStatusCode::REJECT_UNSPECIFIED;
		case WNM_BSS_TM_REJECT_INSUFFICIENT_BEACON:
			return BssTmStatusCode::REJECT_INSUFFICIENT_BEACON;
		case WNM_BSS_TM_REJECT_INSUFFICIENT_CAPABITY:
			return BssTmStatusCode::REJECT_INSUFFICIENT_CAPABITY;
		case WNM_BSS_TM_REJECT_UNDESIRED:
			return BssTmStatusCode::REJECT_BSS_TERMINATION_UNDESIRED;
		case WNM_BSS_TM_REJECT_DELAY_REQUEST:
			return BssTmStatusCode::REJECT_BSS_TERMINATION_DELAY_REQUEST;
		case WNM_BSS_TM_REJECT_STA_CANDIDATE_LIST_PROVIDED:
			return BssTmStatusCode::REJECT_STA_CANDIDATE_LIST_PROVIDED;
		case WNM_BSS_TM_REJECT_NO_SUITABLE_CANDIDATES:
			return BssTmStatusCode::REJECT_NO_SUITABLE_CANDIDATES;
		case WNM_BSS_TM_REJECT_LEAVING_ESS:
			return BssTmStatusCode::REJECT_LEAVING_ESS;
		default:
			return BssTmStatusCode::REJECT_UNSPECIFIED;
	}
}

BssTmDataFlagsMask setBssTmDataFlagsMask(struct wpa_supplicant *wpa_s)
{
	uint32_t flags = 0;

	if (wpa_s->wnm_mode & WNM_BSS_TM_REQ_BSS_TERMINATION_INCLUDED) {
		flags |= static_cast<uint32_t>(BssTmDataFlagsMask::WNM_MODE_BSS_TERMINATION_INCLUDED);
	}
	if (wpa_s->wnm_mode & WNM_BSS_TM_REQ_ESS_DISASSOC_IMMINENT) {
		flags |= static_cast<uint32_t>(BssTmDataFlagsMask::WNM_MODE_ESS_DISASSOCIATION_IMMINENT);
	}
	if (wpa_s->wnm_mode & WNM_BSS_TM_REQ_DISASSOC_IMMINENT) {
		flags |= static_cast<uint32_t>(BssTmDataFlagsMask::WNM_MODE_DISASSOCIATION_IMMINENT);
	}
	if (wpa_s->wnm_mode & WNM_BSS_TM_REQ_ABRIDGED) {
		flags |= static_cast<uint32_t>(BssTmDataFlagsMask::WNM_MODE_ABRIDGED);
	}
	if (wpa_s->wnm_mode & WNM_BSS_TM_REQ_PREF_CAND_LIST_INCLUDED) {
		flags |= static_cast<uint32_t>(BssTmDataFlagsMask::WNM_MODE_PREFERRED_CANDIDATE_LIST_INCLUDED);
	}
#ifdef CONFIG_MBO
	if (wpa_s->wnm_mbo_assoc_retry_delay_present) {
		flags |= static_cast<uint32_t>(BssTmDataFlagsMask::MBO_ASSOC_RETRY_DELAY_INCLUDED);
	}
	if (wpa_s->wnm_mbo_trans_reason_present) {
		flags |= static_cast<uint32_t>(BssTmDataFlagsMask::MBO_TRANSITION_REASON_CODE_INCLUDED);
	}
	if (wpa_s->wnm_mbo_cell_pref_present) {
		flags |= static_cast<uint32_t>(BssTmDataFlagsMask::MBO_CELLULAR_DATA_CONNECTION_PREFERENCE_INCLUDED);
	}
#endif
	return static_cast<BssTmDataFlagsMask>(flags);
}

uint32_t getBssTmDataAssocRetryDelayMs(struct wpa_supplicant *wpa_s)
{
	uint32_t beacon_int;
	uint32_t duration_ms = 0;

	if (wpa_s->current_bss)
		beacon_int = wpa_s->current_bss->beacon_int;
	else
		beacon_int = 100; /* best guess */

	if (wpa_s->wnm_mode & WNM_BSS_TM_REQ_DISASSOC_IMMINENT) {
		// number of tbtts to milliseconds
		duration_ms = wpa_s->wnm_disassoc_timer * beacon_int * 128 / 125;
	}
	if (wpa_s->wnm_mode & WNM_BSS_TM_REQ_BSS_TERMINATION_INCLUDED) {
		//wnm_bss_termination_duration contains 12 bytes of BSS
		//termination duration subelement. Format of IE is
		// Sub eid | Length | BSS termination TSF | Duration
		//	1	 1		 8		2
		// Duration indicates number of minutes for which BSS is not
		// present.
		duration_ms = WPA_GET_LE16(wpa_s->wnm_bss_termination_duration + 10);
		// minutes to milliseconds
		duration_ms = duration_ms * 60 * 1000;
	}
#ifdef CONFIG_MBO
	if (wpa_s->wnm_mbo_assoc_retry_delay_present) {
		// number of seconds to milliseconds
		duration_ms = wpa_s->wnm_mbo_assoc_retry_delay_sec * 1000;
	}
#endif

	return duration_ms;
}
#endif

/**
 * Notify listener about the status of BSS transition management
 * request frame handling.
 *
 * @param wpa_s |wpa_supplicant| struct corresponding to the interface on which
 * the network is present.
 */
void AidlManager::notifyBssTmStatus(struct wpa_supplicant *wpa_s)
{
#ifdef CONFIG_WNM
	std::string aidl_ifname = misc_utils::charBufToString(wpa_s->ifname);
	BssTmData aidl_bsstm_data{};

	aidl_bsstm_data.status = convertSupplicantBssTmStatusToAidl(wpa_s->bss_tm_status);
	aidl_bsstm_data.flags = setBssTmDataFlagsMask(wpa_s);
	aidl_bsstm_data.assocRetryDelayMs = getBssTmDataAssocRetryDelayMs(wpa_s);
#ifdef CONFIG_MBO
	if (wpa_s->wnm_mbo_cell_pref_present) {
		aidl_bsstm_data.mboCellPreference = static_cast
			<MboCellularDataConnectionPrefValue>
			(wpa_s->wnm_mbo_cell_preference);
	}
	if (wpa_s->wnm_mbo_trans_reason_present) {
		aidl_bsstm_data.mboTransitionReason =
			static_cast<MboTransitionReasonCode>
			(wpa_s->wnm_mbo_transition_reason);
	}
#endif

	const std::function<
		ndk::ScopedAStatus(std::shared_ptr<ISupplicantStaIfaceCallback>)>
		func = std::bind(
		&ISupplicantStaIfaceCallback::onBssTmHandlingDone,
		std::placeholders::_1, aidl_bsstm_data);
	callWithEachStaIfaceCallback(aidl_ifname, func);
#endif
}

TransitionDisableIndication setTransitionDisableFlagsMask(u8 bitmap)
{
	uint32_t flags = 0;

	if (bitmap & TRANSITION_DISABLE_WPA3_PERSONAL) {
		flags |= static_cast<uint32_t>(TransitionDisableIndication::
			USE_WPA3_PERSONAL);
		bitmap &= ~TRANSITION_DISABLE_WPA3_PERSONAL;
	}
	if (bitmap & TRANSITION_DISABLE_SAE_PK) {
		flags |= static_cast<uint32_t>(TransitionDisableIndication::
			USE_SAE_PK);
		bitmap &= ~TRANSITION_DISABLE_SAE_PK;
	}
	if (bitmap & TRANSITION_DISABLE_WPA3_ENTERPRISE) {
		flags |= static_cast<uint32_t>(TransitionDisableIndication::
			USE_WPA3_ENTERPRISE);
		bitmap &= ~TRANSITION_DISABLE_WPA3_ENTERPRISE;
	}
	if (bitmap & TRANSITION_DISABLE_ENHANCED_OPEN) {
		flags |= static_cast<uint32_t>(TransitionDisableIndication::
			USE_ENHANCED_OPEN);
		bitmap &= ~TRANSITION_DISABLE_ENHANCED_OPEN;
	}

	if (bitmap != 0) {
		wpa_printf(MSG_WARNING, "Unhandled transition disable bit: 0x%x", bitmap);
	}

	return static_cast<TransitionDisableIndication>(flags);
}

void AidlManager::notifyTransitionDisable(struct wpa_supplicant *wpa_s,
	struct wpa_ssid *ssid, u8 bitmap)
{
	TransitionDisableIndication flag = setTransitionDisableFlagsMask(bitmap);
	const std::function<
		ndk::ScopedAStatus(std::shared_ptr<ISupplicantStaNetworkCallback>)>
		func = std::bind(
		&ISupplicantStaNetworkCallback::onTransitionDisable,
		std::placeholders::_1, flag);

	callWithEachStaNetworkCallback(
		misc_utils::charBufToString(wpa_s->ifname), ssid->id, func);
}

void AidlManager::notifyNetworkNotFound(struct wpa_supplicant *wpa_s)
{
	std::vector<uint8_t> aidl_ssid;

	if (!wpa_s->current_ssid) {
		wpa_printf(MSG_ERROR, "Current network NULL. Drop WPA_EVENT_NETWORK_NOT_FOUND!");
		return;
	}

	aidl_ssid.assign(
			wpa_s->current_ssid->ssid,
			wpa_s->current_ssid->ssid + wpa_s->current_ssid->ssid_len);

	const std::function<
		ndk::ScopedAStatus(std::shared_ptr<ISupplicantStaIfaceCallback>)>
		func = std::bind(
		&ISupplicantStaIfaceCallback::onNetworkNotFound,
		std::placeholders::_1, aidl_ssid);
	callWithEachStaIfaceCallback(misc_utils::charBufToString(wpa_s->ifname), func);
}

void AidlManager::notifyFrequencyChanged(struct wpa_supplicant *wpa_s, int frequency)
{
	if (!wpa_s)
		return;

	std::string aidl_ifname = misc_utils::charBufToString(wpa_s->ifname);
	struct wpa_supplicant *wpa_p2pdev_s = getTargetP2pIfaceForGroup(wpa_s);
	if (wpa_p2pdev_s) {
		// Notify frequency changed event on P2P interface
		const std::function<
			ndk::ScopedAStatus(std::shared_ptr<ISupplicantP2pIfaceCallback>)>
			func = std::bind(&ISupplicantP2pIfaceCallback::onGroupFrequencyChanged,
			std::placeholders::_1, aidl_ifname, frequency);
		// For group notifications, need to use the parent iface for callbacks.
		callWithEachP2pIfaceCallback(misc_utils::charBufToString(wpa_p2pdev_s->ifname), func);
	} else if (wpa_s->current_ssid) {
		// Notify frequency changed event on STA interface
		const std::function<
			ndk::ScopedAStatus(std::shared_ptr<ISupplicantStaIfaceCallback>)>
			func = std::bind(
			&ISupplicantStaIfaceCallback::onBssFrequencyChanged,
			std::placeholders::_1, frequency);
		callWithEachStaIfaceCallback(aidl_ifname, func);
	} else {
		wpa_printf(MSG_INFO, "Drop frequency changed event");
		return;
	}
}

void AidlManager::notifyCertification(struct wpa_supplicant *wpa_s,
		int depth, const char *subject,
		const char *altsubject[],
		int num_altsubject,
		const char *cert_hash,
		const struct wpabuf *cert)
{
	if (!wpa_s->current_ssid) {
		wpa_printf(MSG_ERROR, "Current network NULL. Drop Certification event!");
		return;
	}
	struct wpa_ssid *current_ssid = wpa_s->current_ssid;
	if (!wpa_key_mgmt_wpa_ieee8021x(current_ssid->key_mgmt)) {
		return;
	}
	if (NULL == subject || NULL == cert_hash || NULL == cert) {
		wpa_printf(MSG_ERROR,
				"Incomplete certificate information. Drop Certification event!");
		return;
	}
	if (current_ssid->eap.cert.ca_cert) {
		return;
	}

	wpa_printf(MSG_DEBUG, "notifyCertification: depth=%d subject=%s hash=%s cert-size=%zu",
			depth, subject, cert_hash, cert->used);
	std::vector<uint8_t> subjectBlob(subject, subject + strlen(subject));
	std::vector<uint8_t> certHashBlob(cert_hash, cert_hash + strlen(cert_hash));
	std::vector<uint8_t> certBlob(cert->buf, cert->buf + cert->used);

	const std::function<
		ndk::ScopedAStatus(std::shared_ptr<ISupplicantStaNetworkCallback>)>
		func = std::bind(
		&ISupplicantStaNetworkCallback::onServerCertificateAvailable,
		std::placeholders::_1,
		depth,
		subjectBlob,
		certHashBlob,
		certBlob);

	callWithEachStaNetworkCallback(
		misc_utils::charBufToString(wpa_s->ifname), current_ssid->id, func);
}

void AidlManager::notifyAuxiliaryEvent(struct wpa_supplicant *wpa_s,
	AuxiliarySupplicantEventCode event_code, const char *reason_string)
{
	if (!wpa_s)
		return;

	const std::function<
		ndk::ScopedAStatus(std::shared_ptr<ISupplicantStaIfaceCallback>)>
		func = std::bind(
		&ISupplicantStaIfaceCallback::onAuxiliarySupplicantEvent,
		std::placeholders::_1, event_code, macAddrToVec(wpa_s->bssid),
		misc_utils::charBufToString(reason_string));
	callWithEachStaIfaceCallback(
		misc_utils::charBufToString(wpa_s->ifname), func);
}

/**
 * Retrieve the |ISupplicantP2pIface| aidl object reference using the provided
 * ifname.
 *
 * @param ifname Name of the corresponding interface.
 * @param iface_object Aidl reference corresponding to the iface.
 *
 * @return 0 on success, 1 on failure.
 */
int AidlManager::getP2pIfaceAidlObjectByIfname(
	const std::string &ifname, std::shared_ptr<ISupplicantP2pIface> *iface_object)
{
	if (ifname.empty() || !iface_object)
		return 1;

	auto iface_object_iter = p2p_iface_object_map_.find(ifname);
	if (iface_object_iter == p2p_iface_object_map_.end())
		return 1;

	*iface_object = iface_object_iter->second;
	return 0;
}

/**
 * Retrieve the |ISupplicantStaIface| aidl object reference using the provided
 * ifname.
 *
 * @param ifname Name of the corresponding interface.
 * @param iface_object Aidl reference corresponding to the iface.
 *
 * @return 0 on success, 1 on failure.
 */
int AidlManager::getStaIfaceAidlObjectByIfname(
	const std::string &ifname, std::shared_ptr<ISupplicantStaIface> *iface_object)
{
	if (ifname.empty() || !iface_object)
		return 1;

	auto iface_object_iter = sta_iface_object_map_.find(ifname);
	if (iface_object_iter == sta_iface_object_map_.end())
		return 1;

	*iface_object = iface_object_iter->second;
	return 0;
}

/**
 * Retrieve the |ISupplicantP2pNetwork| aidl object reference using the provided
 * ifname and network_id.
 *
 * @param ifname Name of the corresponding interface.
 * @param network_id ID of the corresponding network.
 * @param network_object Aidl reference corresponding to the network.
 *
 * @return 0 on success, 1 on failure.
 */
int AidlManager::getP2pNetworkAidlObjectByIfnameAndNetworkId(
	const std::string &ifname, int network_id,
	std::shared_ptr<ISupplicantP2pNetwork> *network_object)
{
	if (ifname.empty() || network_id < 0 || !network_object)
		return 1;

	// Generate the key to be used to lookup the network.
	const std::string network_key =
		getNetworkObjectMapKey(ifname, network_id);

	auto network_object_iter = p2p_network_object_map_.find(network_key);
	if (network_object_iter == p2p_network_object_map_.end())
		return 1;

	*network_object = network_object_iter->second;
	return 0;
}

/**
 * Retrieve the |ISupplicantStaNetwork| aidl object reference using the provided
 * ifname and network_id.
 *
 * @param ifname Name of the corresponding interface.
 * @param network_id ID of the corresponding network.
 * @param network_object Aidl reference corresponding to the network.
 *
 * @return 0 on success, 1 on failure.
 */
int AidlManager::getStaNetworkAidlObjectByIfnameAndNetworkId(
	const std::string &ifname, int network_id,
	std::shared_ptr<ISupplicantStaNetwork> *network_object)
{
	if (ifname.empty() || network_id < 0 || !network_object)
		return 1;

	// Generate the key to be used to lookup the network.
	const std::string network_key =
		getNetworkObjectMapKey(ifname, network_id);

	auto network_object_iter = sta_network_object_map_.find(network_key);
	if (network_object_iter == sta_network_object_map_.end())
		return 1;

	*network_object = network_object_iter->second;
	return 0;
}

/**
 * Add a new |ISupplicantCallback| aidl object reference to our
 * global callback list.
 *
 * @param callback Aidl reference of the |ISupplicantCallback| object.
 *
 * @return 0 on success, 1 on failure.
 */
int AidlManager::addSupplicantCallbackAidlObject(
	const std::shared_ptr<ISupplicantCallback> &callback)
{
	return registerForDeathAndAddCallbackAidlObjectToList<
		ISupplicantCallback>(
		death_notifier_, callback, supplicant_callbacks_);
}

/**
 * Store the |INonStandardCertCallback| aidl object reference.
 *
 * @param callback Aidl reference of the |INonStandardCertCallback| object.
 *
 * @return 0 on success, 1 on failure.
 */
int AidlManager::registerNonStandardCertCallbackAidlObject(
	const std::shared_ptr<INonStandardCertCallback> &callback)
{
	if (callback == nullptr) return 1;
	non_standard_cert_callback_ = callback;
	return 0;
}

/**
 * Add a new rtt controller event callback aidl object reference to the
 * rtt controller callback list.
 *
 * @param ifname Name of the corresponding interface.
 * @param callback Aidl reference of the callback object.
 *
 * @return 0 on success, 1 on failure.
 */
int AidlManager::addWifiRttControllerEventCallbackAidlObject(
	const std::string &ifname,
	const std::shared_ptr<ISupplicantWifiRttControllerEventCallback>
		&callback)
{
	bool success = addWifiRttControllerEventCallbackAidlObjectToMap(
		death_notifier_, ifname, callback, wifi_rtt_controller_callbacks_map_);
	wpa_printf(MSG_INFO, "addWifiRttControllerEventCallbackAidlObject: %s on interface: %s",
			success == 0 ? "succeeded" : "failed",
			ifname.c_str());
	return success;

}

/**
 * Creates a new Wifi RTT controller AIDL object for the given interface, or
 * retrieves the existing one.
 *
 * @param ifname Name of the interface.
 * @param rtt_controller_object Aidl reference of the rtt controller object.
 *
 * @return 0 on success, 1 on failure.
 */
int AidlManager::createOrGetWifiRttControllerAidlObject(
	const std::string &ifname,
	std::shared_ptr<ISupplicantWifiRttController> *rtt_controller_object)
{
	struct wpa_supplicant *wpa_s = wpa_supplicant_get_iface(
		wpa_global_, ifname.c_str());
	if (!wpa_s) {
		return 1;
	}

	const auto &rtt_controller_iter =
		wifi_rtt_controller_object_map_.find(ifname);
	if (rtt_controller_iter != wifi_rtt_controller_object_map_.end()) {
		*rtt_controller_object = rtt_controller_iter->second;
		return 0;
	}

	std::shared_ptr<SupplicantWifiRttController> rtt_controller =
	    SupplicantWifiRttController::create(wpa_global_, ifname.c_str());
	if (addAidlObjectToMap<SupplicantWifiRttController>(
		ifname, rtt_controller, wifi_rtt_controller_object_map_)) {
		wpa_printf(
			MSG_ERROR,
			"Failed to register RTT controller with AIDL "
			"control: %s",
			ifname.c_str());
		return 1;
	}
	wpa_printf(MSG_INFO,
		"Added RTT controller object to AIDL "
		"interface: %s",
		wpa_s->ifname);
	*rtt_controller_object = rtt_controller;
	return 0;
}

/**
 * Add a new iface callback aidl object reference to our
 * interface callback list.
 *
 * @param ifname Name of the corresponding interface.
 * @param callback Aidl reference of the callback object.
 *
 * @return 0 on success, 1 on failure.
 */
int AidlManager::addP2pIfaceCallbackAidlObject(
	const std::string &ifname,
	const std::shared_ptr<ISupplicantP2pIfaceCallback> &callback)
{
	return addIfaceCallbackAidlObjectToMap(
		death_notifier_, ifname, callback, p2p_iface_callbacks_map_);
}

/**
 * Add a new iface callback aidl object reference to our
 * interface callback list.
 *
 * @param ifname Name of the corresponding interface.
 * @param callback Aidl reference of the callback object.
 *
 * @return 0 on success, 1 on failure.
 */
int AidlManager::addStaIfaceCallbackAidlObject(
	const std::string &ifname,
	const std::shared_ptr<ISupplicantStaIfaceCallback> &callback)
{
	return addIfaceCallbackAidlObjectToMap(
		death_notifier_, ifname, callback, sta_iface_callbacks_map_);
}

/**
 * Add a new network callback aidl object reference to our network callback
 * list.
 *
 * @param ifname Name of the corresponding interface.
 * @param network_id ID of the corresponding network.
 * @param callback Aidl reference of the callback object.
 *
 * @return 0 on success, 1 on failure.
 */
int AidlManager::addStaNetworkCallbackAidlObject(
	const std::string &ifname, int network_id,
	const std::shared_ptr<ISupplicantStaNetworkCallback> &callback)
{
	return addNetworkCallbackAidlObjectToMap(
		death_notifier_, ifname, network_id, callback,
		sta_network_callbacks_map_);
}

/**
 * Finds the correct |wpa_supplicant| object for P2P notifications
 *
 * @param wpa_s the |wpa_supplicant| that triggered the P2P event.
 * @return appropriate |wpa_supplicant| object or NULL if not found.
 */
struct wpa_supplicant *AidlManager::getTargetP2pIfaceForGroup(
		struct wpa_supplicant *wpa_group_s)
{
	if (!wpa_group_s || !wpa_group_s->parent)
		return NULL;

	struct wpa_supplicant *target_wpa_s = wpa_group_s->parent;

	// check wpa_supplicant object is a p2p device interface
	if ((wpa_group_s == wpa_group_s->p2pdev) && wpa_group_s->p2p_mgmt) {
		if (p2p_iface_object_map_.find(wpa_group_s->ifname) !=
			p2p_iface_object_map_.end())
			return wpa_group_s;
	}

	if (p2p_iface_object_map_.find(target_wpa_s->ifname) !=
		p2p_iface_object_map_.end())
		return target_wpa_s;

	// try P2P device if available
	if (!target_wpa_s->p2pdev || !target_wpa_s->p2pdev->p2p_mgmt)
		return NULL;

	target_wpa_s = target_wpa_s->p2pdev;
	if (p2p_iface_object_map_.find(target_wpa_s->ifname) !=
		p2p_iface_object_map_.end())
		return target_wpa_s;

	return NULL;
}

/**
 * Removes the provided |ISupplicantCallback| aidl object reference
 * from our global callback list.
 *
 * @param callback Aidl reference of the |ISupplicantCallback| object.
 */
void AidlManager::removeSupplicantCallbackAidlObject(
	const std::shared_ptr<ISupplicantCallback> &callback)
{
	supplicant_callbacks_.erase(
		std::remove(
		supplicant_callbacks_.begin(), supplicant_callbacks_.end(),
		callback),
		supplicant_callbacks_.end());
}

/**
 * Removes the provided iface callback aidl object reference from
 * our interface callback list.
 *
 * @param ifname Name of the corresponding interface.
 * @param callback Aidl reference of the callback object.
 */
void AidlManager::removeP2pIfaceCallbackAidlObject(
	const std::string &ifname,
	const std::shared_ptr<ISupplicantP2pIfaceCallback> &callback)
{
	return removeIfaceCallbackAidlObjectFromMap(
		ifname, callback, p2p_iface_callbacks_map_);
}

/**
 * Removes the provided iface callback aidl object reference from
 * our interface callback list.
 *
 * @param ifname Name of the corresponding interface.
 * @param callback Aidl reference of the callback object.
 */
void AidlManager::removeStaIfaceCallbackAidlObject(
	const std::string &ifname,
	const std::shared_ptr<ISupplicantStaIfaceCallback> &callback)
{
	return removeIfaceCallbackAidlObjectFromMap(
		ifname, callback, sta_iface_callbacks_map_);
}

/**
 * Removes the provided network callback aidl object reference from
 * our network callback list.
 *
 * @param ifname Name of the corresponding interface.
 * @param network_id ID of the corresponding network.
 * @param callback Aidl reference of the callback object.
 */
void AidlManager::removeStaNetworkCallbackAidlObject(
	const std::string &ifname, int network_id,
	const std::shared_ptr<ISupplicantStaNetworkCallback> &callback)
{
	return removeNetworkCallbackAidlObjectFromMap(
		ifname, network_id, callback, sta_network_callbacks_map_);
}

/**
 * Helper function to invoke the provided callback method on all the
 * registered |ISupplicantCallback| callback aidl objects.
 *
 * @param method Pointer to the required aidl method from
 * |ISupplicantCallback|.
 */
void AidlManager::callWithEachSupplicantCallback(
	const std::function<ndk::ScopedAStatus(std::shared_ptr<ISupplicantCallback>)> &method)
{
	for (const auto &callback : supplicant_callbacks_) {
		if (!method(callback).isOk()) {
			wpa_printf(MSG_ERROR, "Failed to invoke AIDL callback");
		}
	}
}

/**
 * Helper function to invoke the provided callback method on all the
 * registered iface callback aidl objects for the specified
 * |ifname|.
 *
 * @param ifname Name of the corresponding interface.
 * @param method Pointer to the required aidl method from
 * |ISupplicantIfaceCallback|.
 */
void AidlManager::callWithEachP2pIfaceCallback(
	const std::string &ifname,
	const std::function<ndk::ScopedAStatus(std::shared_ptr<ISupplicantP2pIfaceCallback>)>
	&method)
{
	callWithEachIfaceCallback(ifname, method, p2p_iface_callbacks_map_);
}

/**
 * Helper function to invoke the provided callback method on all the
 * registered interface callback aidl objects for the specified
 * |ifname|.
 *
 * @param ifname Name of the corresponding interface.
 * @param method Pointer to the required aidl method from
 * |ISupplicantIfaceCallback|.
 */
void AidlManager::callWithEachStaIfaceCallback(
	const std::string &ifname,
	const std::function<ndk::ScopedAStatus(std::shared_ptr<ISupplicantStaIfaceCallback>)>
	&method)
{
	callWithEachIfaceCallback(ifname, method, sta_iface_callbacks_map_);
}

#ifdef MAINLINE_SUPPLICANT
/**
 * Helper function to invoke the provided callback method on all the
 * registered interface callback aidl objects for the specified
 * |ifname|.
 *
 * @param ifname Name of the corresponding interface.
 * @param method Pointer to the required aidl method from
 * |ISupplicantNanIfaceEventCallback|.
 */
void AidlManager::callWithEachNanIfaceCallback(
	const std::string &ifname,
	const std::function<ndk::ScopedAStatus(
	std::shared_ptr<NanIface::ISupplicantNanIfaceEventCallback>)> &method)
{
	if (ifname.empty()) return;

	callWithEachIfaceCallback(ifname, method, nan_iface_callbacks_map_);
}
#endif

/**
 * Helper function to invoke the provided callback method on all the
 * registered network callback aidl objects for the specified
 * |ifname| & |network_id|.
 *
 * @param ifname Name of the corresponding interface.
 * @param network_id ID of the corresponding network.
 * @param method Pointer to the required aidl method from
 * |ISupplicantStaNetworkCallback|.
 */
void AidlManager::callWithEachStaNetworkCallback(
	const std::string &ifname, int network_id,
	const std::function<
	ndk::ScopedAStatus(std::shared_ptr<ISupplicantStaNetworkCallback>)> &method)
{
	callWithEachNetworkCallback(
		ifname, network_id, method, sta_network_callbacks_map_);
}

/**
 * Helper function to invoke the provided callback method on all the
 * registered rtt callback aidl objects for the specified
 * |ifname|.
 *
 * @param ifname Name of the corresponding interface.
 * @param method Pointer to the required aidl method from
 * |ISupplicantIfaceCallback|.
 */
void AidlManager::callWithEachWifiRttControllerEventCallback(
	const std::string &ifname,
	const std::function<ndk::ScopedAStatus(std::shared_ptr<ISupplicantWifiRttControllerEventCallback>)>
	&method)
{
	auto it = wifi_rtt_controller_callbacks_map_.find(ifname);
	if (it != wifi_rtt_controller_callbacks_map_.end()) {
		callWithEachWifiRttControllerCallback(ifname, method, wifi_rtt_controller_callbacks_map_);
		return;
	}
	// Fallback to any registered RTT controller callback if ifname not found
	// (e.g. for Aware RTT where driver events arrive on nan0 while callback is registered on wlan0)
	for (const auto &pair : wifi_rtt_controller_callbacks_map_) {
		callWithEachWifiRttControllerCallback(pair.first, method, wifi_rtt_controller_callbacks_map_);
	}
}

#ifdef MAINLINE_SUPPLICANT
/**
 * Add a new iface callback aidl object reference to our
 * nan interface callback list.
 *
 * @param ifname Name of the corresponding interface.
 * @param callback Aidl reference of the callback object.
 *
 * @return 0 on success, 1 on failure.
 */
int AidlManager::addNanIfaceCallbackAidlObject(
	const std::string &ifname,
	const std::shared_ptr<NanIface::ISupplicantNanIfaceEventCallback> &callback) {
	return addIfaceCallbackAidlObjectToMap(
		death_notifier_, ifname, callback, nan_iface_callbacks_map_);
}

/**
 * Retrieve the |NanIface| aidl object reference using the provided
 * ifname.
 *
 * @param ifname Name of the corresponding interface.
 * @iface_object Aidl reference corresponding to the iface.
 *
 * @return 0 on success, 1 on failure.
 */
int AidlManager::getNanIfaceAidlObjectByIfname(
	const std::string &ifname, std::shared_ptr<NanIface> *iface_object)
{
	if (ifname.empty() || !iface_object)
		return 1;

	auto iface_object_iter = nan_iface_object_map_.find(ifname);
	if (iface_object_iter == nan_iface_object_map_.end())
		return 1;

	*iface_object = iface_object_iter->second;
	return 0;
}
#endif

void AidlManager::notifyQosPolicyReset(
	struct wpa_supplicant *wpa_s)
{
	if (!wpa_s)
		return;

	callWithEachStaIfaceCallback(
		misc_utils::charBufToString(wpa_s->ifname), std::bind(
			&ISupplicantStaIfaceCallback::onQosPolicyReset,
			std::placeholders::_1));
}

void AidlManager::notifyQosPolicyRequest(struct wpa_supplicant *wpa_s,
	struct dscp_policy_data *policies, int num_policies)
{
	if (!wpa_s || !policies)
		return;

	std::vector<QosPolicyData> qosPolicyData;
	uint32_t mask = 0;

	for (int num = 0; num < num_policies; num++) {
		QosPolicyData policy;
		QosPolicyClassifierParams classifier_params;
		QosPolicyClassifierParamsMask classifier_param_mask;
		bool ip_ver4 = false;

		if (policies[num].type4_param.ip_version == 4) {
			classifier_params.ipVersion = IpVersion::VERSION_4;
			ip_ver4 = true;
		} else {
			classifier_params.ipVersion = IpVersion::VERSION_6;
			ip_ver4 = false;
		}

		// classifier_mask parameters are defined in IEEE Std 802.11-2020, Table 9-170
		if (policies[num].type4_param.classifier_mask & BIT(1)) {
			mask |= static_cast<uint32_t>(QosPolicyClassifierParamsMask::SRC_IP);
			if (ip_ver4) {
				classifier_params.srcIp =
					byteArrToVec((const uint8_t *)
						&policies[num].type4_param.ip_params.v4.src_ip, 4);
			} else {
				classifier_params.srcIp =
					byteArrToVec((const uint8_t *)
						&policies[num].type4_param.ip_params.v6.src_ip, 16);
			}
		}
		if (policies[num].type4_param.classifier_mask & BIT(2)) {
			mask |= static_cast<uint32_t>(QosPolicyClassifierParamsMask::DST_IP);
			if (ip_ver4){
				classifier_params.dstIp =
					byteArrToVec((const uint8_t *)
						&policies[num].type4_param.ip_params.v4.dst_ip, 4);
			} else {
				classifier_params.dstIp =
					byteArrToVec((const uint8_t *)
						&policies[num].type4_param.ip_params.v6.dst_ip, 16);
			}
		}
		if (policies[num].type4_param.classifier_mask & BIT(3)) {
			mask |= static_cast<uint32_t>(QosPolicyClassifierParamsMask::SRC_PORT);
			if (ip_ver4){
				classifier_params.srcPort =
					policies[num].type4_param.ip_params.v4.src_port;
			} else {
				classifier_params.srcPort =
					policies[num].type4_param.ip_params.v6.src_port;
			}
		}

		if (policies[num].type4_param.classifier_mask & BIT(4)) {
			mask |= static_cast<uint32_t>(
				QosPolicyClassifierParamsMask::DST_PORT_RANGE);
			if (ip_ver4) {
				classifier_params.dstPortRange.startPort =
					policies[num].type4_param.ip_params.v4.dst_port;
				classifier_params.dstPortRange.endPort =
					policies[num].type4_param.ip_params.v4.dst_port;
			} else {
				classifier_params.dstPortRange.startPort =
					policies[num].type4_param.ip_params.v6.dst_port;
				classifier_params.dstPortRange.endPort =
					policies[num].type4_param.ip_params.v6.dst_port;
			}
		} else if (policies[num].port_range_info) {
			mask |= static_cast<uint32_t>(
				QosPolicyClassifierParamsMask::DST_PORT_RANGE);
			classifier_params.dstPortRange.startPort = policies[num].start_port;
			classifier_params.dstPortRange.endPort = policies[num].end_port;
		}
		if (policies[num].type4_param.classifier_mask & BIT(6)) {
			mask |= static_cast<uint32_t>(
				QosPolicyClassifierParamsMask::PROTOCOL_NEXT_HEADER);
			if (ip_ver4) {
				classifier_params.protocolNextHdr = static_cast<ProtocolNextHeader>(
					policies[num].type4_param.ip_params.v4.protocol);
			} else {
				classifier_params.protocolNextHdr = static_cast<ProtocolNextHeader>(
					policies[num].type4_param.ip_params.v6.next_header);
			}
		}
		if (policies[num].type4_param.classifier_mask & BIT(7)) {
			mask |= static_cast<uint32_t>(QosPolicyClassifierParamsMask::FLOW_LABEL);
			classifier_params.flowLabelIpv6 =
				byteArrToVec(policies[num].type4_param.ip_params.v6.flow_label, 3);
		}
		if (policies[num].domain_name_len != 0) {
			mask |= static_cast<uint32_t>(QosPolicyClassifierParamsMask::DOMAIN_NAME);
			classifier_params.domainName =
				std::string(
					reinterpret_cast<const char *>(policies[num].domain_name),
					policies[num].domain_name_len);
		}

		classifier_params.classifierParamMask =
			static_cast<QosPolicyClassifierParamsMask>(mask);
		policy.policyId = policies[num].policy_id;
		policy.requestType = static_cast<QosPolicyRequestType>(policies[num].req_type);
		policy.dscp = policies[num].dscp;
		policy.classifierParams = classifier_params;

		qosPolicyData.push_back(policy);
	}

	callWithEachStaIfaceCallback(
		misc_utils::charBufToString(wpa_s->ifname), std::bind(
			&ISupplicantStaIfaceCallback::onQosPolicyRequest,
			std::placeholders::_1, wpa_s->dscp_req_dialog_token, qosPolicyData));
}

void AidlManager::notifyMloLinksInfoChanged(struct wpa_supplicant *wpa_s,
						enum mlo_info_change_reason reason)
{
	if (!wpa_s)
		return;

	if (sta_iface_object_map_.find(wpa_s->ifname) ==
		sta_iface_object_map_.end())
		return;

	callWithEachStaIfaceCallback(
		misc_utils::charBufToString(wpa_s->ifname),
		std::bind(&ISupplicantStaIfaceCallback::onMloLinksInfoChanged,
			  std::placeholders::_1,
			  static_cast<ISupplicantStaIfaceCallback::MloLinkInfoChangeReason>(reason)));
}

ssize_t AidlManager::getCertificate(const char* alias, uint8_t** value) {
	if (alias == nullptr || value == nullptr) {
		wpa_printf(MSG_ERROR, "Null pointer argument was passed to getCertificate");
		return -1;
	}
	if (auto cert = certificate_utils::getCertificate(alias, non_standard_cert_callback_)) {
		*value = (uint8_t *) os_malloc(cert->size());
		if (*value == nullptr) return -1;
		os_memcpy(*value, cert->data(), cert->size());
		return cert->size();
	}
	return -1;
}

ssize_t AidlManager::listAliases(const char *prefix, char ***aliases) {
	if (prefix == nullptr || aliases == nullptr) {
		wpa_printf(MSG_ERROR, "Null pointer argument was passed to listAliases");
		return -1;
	}

	if (auto results =
			certificate_utils::listAliases(prefix, non_standard_cert_callback_)) {
		int count = results->size();
		*aliases = (char **) os_malloc(sizeof(char *) * count);
		if (*aliases == nullptr) {
			wpa_printf(MSG_ERROR, "listAliases: os_malloc alias array error");
			return -1;
		}
		os_memset(*aliases, 0, sizeof(char *) * count);

		int index = 0;
		for (auto it = results->begin(); it != results->end(); ++it) {
			int alias_len = it->length();
			char *alias = (char *) os_malloc(alias_len + 1);
			if (alias == nullptr) {
				wpa_printf(MSG_ERROR, "listAliases: os_malloc alias string error");
				for (int i = 0; i < index; ++i) os_free((*aliases)[i]);
				os_free(*aliases);
				return -1;
			}
			os_memcpy(alias, it->data(), alias_len + 1);
			(*aliases)[index] = alias;
			index++;
		}
		return count;
	}
	return -1;
}

QosPolicyScsResponseStatusCode getQosPolicyScsResponseStatusCode(int scsResponseCode)
{
	QosPolicyScsResponseStatusCode status = QosPolicyScsResponseStatusCode::TIMEOUT;
	/* Status code as per Ieee802.11-2020 Table 9-50—Status codes */
	switch (scsResponseCode) {
		case 0: /* SUCCESS */
			status = QosPolicyScsResponseStatusCode::SUCCESS;
			break;
		case 37: /* REQUEST_DECLINED */
			status = QosPolicyScsResponseStatusCode::TCLAS_REQUEST_DECLINED;
			break;
		case 56: /* REQUESTED_TCLAS_NOT_SUPPORTED */
		case 80: /* REQUESTED_TCLAS_NOT_SUPPORTED */
			status = QosPolicyScsResponseStatusCode::TCLAS_NOT_SUPPORTED_BY_AP;
			break;
		case 57: /* INSUFFICIENT_TCLAS_PROCESSING_RESOURCES */
			status = QosPolicyScsResponseStatusCode::TCLAS_INSUFFICIENT_RESOURCES;
			break;
		case 81: /* TCLAS_RESOURCES_EXHAUSTED */
			status = QosPolicyScsResponseStatusCode::TCLAS_RESOURCES_EXHAUSTED;
			break;
		case 128: /* TCLAS_PROCESSING_TERMINATED_INSUFFICIENT_QOS */
			status = QosPolicyScsResponseStatusCode::TCLAS_PROCESSING_TERMINATED_INSUFFICIENT_QOS;
			break;
		case 129: /* TCLAS_PROCESSING_TERMINATED_POLICY_CONFLICT */
			status = QosPolicyScsResponseStatusCode::TCLAS_PROCESSING_TERMINATED_POLICY_CONFLICT;
			break;
		case 97: /* TCLAS_PROCESSING_TERMINATED */
			status = QosPolicyScsResponseStatusCode::TCLAS_PROCESSING_TERMINATED;
			break;
		default:
			status = QosPolicyScsResponseStatusCode::TIMEOUT;
			break;
		return status;
	}
	return status;
}

void AidlManager::notifyQosPolicyScsResponse(struct wpa_supplicant *wpa_s,
		unsigned int count, int **scs_resp)
{
	if (!wpa_s || !count || !scs_resp)
		return;

	std::vector<QosPolicyScsResponseStatus> scsResponses;

	for (int i = 0; i < count; i++) {
		QosPolicyScsResponseStatus resp;
		resp.policyId = scs_resp[0][i] & 0xFF;
		resp.qosPolicyScsResponseStatusCode = getQosPolicyScsResponseStatusCode(scs_resp[1][i]);
		scsResponses.push_back(resp);
	}
	callWithEachStaIfaceCallback(
		misc_utils::charBufToString(wpa_s->ifname), std::bind(
			&ISupplicantStaIfaceCallback::onQosPolicyResponseForScs,
			std::placeholders::_1, scsResponses));
}

void AidlManager::notifyUsdPublishStarted(struct wpa_supplicant *wpa_s,
		int cmd_id, int publish_id)
{
	if (!wpa_s) return;
	if (!areAidlServiceAndClientAtLeastVersion(4)) return;
	callWithEachStaIfaceCallback(
		misc_utils::charBufToString(wpa_s->ifname), std::bind(
			&ISupplicantStaIfaceCallback::onUsdPublishStarted,
			std::placeholders::_1, cmd_id, publish_id));
}
void AidlManager::notifyUsdSubscribeStarted(struct wpa_supplicant *wpa_s,
		int cmd_id, int subscribe_id)
{
	if (!wpa_s) return;
	if (!areAidlServiceAndClientAtLeastVersion(4)) return;
	callWithEachStaIfaceCallback(
		misc_utils::charBufToString(wpa_s->ifname), std::bind(
			&ISupplicantStaIfaceCallback::onUsdSubscribeStarted,
			std::placeholders::_1, cmd_id, subscribe_id));
}
void AidlManager::notifyUsdPublishConfigFailed(struct wpa_supplicant *wpa_s,
	int cmd_id, ISupplicantStaIfaceCallback::UsdConfigErrorCode error_code)
{
	if (!wpa_s) return;
	if (!areAidlServiceAndClientAtLeastVersion(4)) return;
	callWithEachStaIfaceCallback(
		misc_utils::charBufToString(wpa_s->ifname), std::bind(
			&ISupplicantStaIfaceCallback::onUsdPublishConfigFailed,
			std::placeholders::_1, cmd_id, error_code));
}

void AidlManager::notifyUsdSubscribeConfigFailed(struct wpa_supplicant *wpa_s,
	int cmd_id, ISupplicantStaIfaceCallback::UsdConfigErrorCode error_code)
{
	if (!wpa_s) return;
	if (!areAidlServiceAndClientAtLeastVersion(4)) return;
	callWithEachStaIfaceCallback(
		misc_utils::charBufToString(wpa_s->ifname), std::bind(
			&ISupplicantStaIfaceCallback::onUsdSubscribeConfigFailed,
			std::placeholders::_1, cmd_id, error_code));
}

UsdServiceProtoType convertUsdServiceProtoTypeToAidl(nan_service_protocol_type type) {
	switch (type) {
		case NAN_SRV_PROTO_GENERIC:
			return UsdServiceProtoType::GENERIC;
		case NAN_SRV_PROTO_CSA_MATTER:
			return UsdServiceProtoType::CSA_MATTER;
		default:
			// Should not reach here
			wpa_printf(MSG_ERROR, "Received invalid USD proto type %d from internal",
				static_cast<int>(type));
			return UsdServiceProtoType::GENERIC;
	}
}

P2pUsdBasedServiceDiscoveryResultParams createP2pUsdBasedServiceDiscoveryResult(
		enum nan_service_protocol_type srv_proto_type,
		int own_id, int peer_id, const u8 *peer_addr,
		const u8 *ssi, size_t ssi_len) {
	P2pUsdBasedServiceDiscoveryResultParams p2pServiceDiscoveryInfo;
	p2pServiceDiscoveryInfo.peerMacAddress = macAddrToArray(peer_addr);
	p2pServiceDiscoveryInfo.sessionId = own_id;
	p2pServiceDiscoveryInfo.peerSessionId = peer_id;
	p2pServiceDiscoveryInfo.serviceProtocolType = static_cast<int>(srv_proto_type);
	if (ssi != NULL) {
		p2pServiceDiscoveryInfo.serviceSpecificInfo = byteArrToVec(ssi, ssi_len);
	}
	return p2pServiceDiscoveryInfo;
}

#ifdef CONFIG_PR
static struct pr_device * getPeerPrDevice(struct pr_data *pr, const u8 *addr)
{
	struct pr_device *dev;

	if (!pr)
		return NULL;

	dl_list_for_each(dev, &pr->devices, struct pr_device, list) {
		if (ether_addr_equal(dev->pr_device_addr, addr))
			return dev;
	}
	return NULL;
}

static void convertEdcaFormatAndBwToAidl(UsdServiceDiscoveryInfo& info,
		enum edca_format_and_bw_value format_bw) {
	switch (format_bw) {
		case EDCA_FORMAT_AND_BW_VHT20:
			info.prInfo->maxSupportedPacketBandwidthEdcaBased =
				RttBw::BW_20MHZ;
			info.prInfo->maxSupportedPreambleEdcaBased =
				RttPreamble::VHT;
			break;
		case EDCA_FORMAT_AND_BW_HT40:
			info.prInfo->maxSupportedPacketBandwidthEdcaBased =
				RttBw::BW_40MHZ;
			info.prInfo->maxSupportedPreambleEdcaBased =
				RttPreamble::HT;
			break;
		case EDCA_FORMAT_AND_BW_VHT40:
			info.prInfo->maxSupportedPacketBandwidthEdcaBased =
				RttBw::BW_40MHZ;
			info.prInfo->maxSupportedPreambleEdcaBased =
				RttPreamble::VHT;
			break;
		case EDCA_FORMAT_AND_BW_VHT80:
			info.prInfo->maxSupportedPacketBandwidthEdcaBased =
				RttBw::BW_80MHZ;
			info.prInfo->maxSupportedPreambleEdcaBased =
				RttPreamble::VHT;
			break;
		case EDCA_FORMAT_AND_BW_VHT80P80:
			info.prInfo->maxSupportedPacketBandwidthEdcaBased =
				RttBw::BW_160MHZ;
			info.prInfo->maxSupportedPreambleEdcaBased =
				RttPreamble::VHT;
			break;
		case EDCA_FORMAT_AND_BW_VHT160_DUAL_LO:
			info.prInfo->maxSupportedPacketBandwidthEdcaBased =
				RttBw::BW_160MHZ;
			info.prInfo->maxSupportedPreambleEdcaBased =
				RttPreamble::VHT;
			break;
		default:
			wpa_printf(MSG_ERROR, "PR: EDCA format and bandwidth conversion failed,"
				" unknown format_bw: %d", static_cast<int>(format_bw));
			info.prInfo->maxSupportedPacketBandwidthEdcaBased = RttBw::INVALID;
			info.prInfo->maxSupportedPreambleEdcaBased = RttPreamble::INVALID;
	}
}

static void convertNtbFormatAndBwToAidl(UsdServiceDiscoveryInfo &info,
		enum ntb_format_and_bw_value format_bw)
{
	switch (format_bw) {
		case NTB_FORMAT_AND_BW_HE20:
			info.prInfo->maxSupportedPacketBandwidthNtb =
				RttBw::BW_20MHZ;
			info.prInfo->maxSupportedPreambleNtb =
				RttPreamble::HE;
			break;
		case NTB_FORMAT_AND_BW_HE40:
			info.prInfo->maxSupportedPacketBandwidthNtb =
				RttBw::BW_40MHZ;
			info.prInfo->maxSupportedPreambleNtb =
				RttPreamble::HE;
			break;
		case NTB_FORMAT_AND_BW_HE80:
			info.prInfo->maxSupportedPacketBandwidthNtb =
				RttBw::BW_80MHZ;
			info.prInfo->maxSupportedPreambleNtb =
				RttPreamble::HE;
			break;
		case NTB_FORMAT_AND_BW_HE80P80:
			info.prInfo->maxSupportedPacketBandwidthNtb =
				RttBw::BW_160MHZ;
			info.prInfo->maxSupportedPreambleNtb =
				RttPreamble::HE;
			break;
		case NTB_FORMAT_AND_BW_HE160_DUAL_LO:
			info.prInfo->maxSupportedPacketBandwidthNtb =
				RttBw::BW_160MHZ;
			info.prInfo->maxSupportedPreambleNtb =
				RttPreamble::HE;
			break;
		case NTB_FORMAT_AND_BW_HE160_SINGLE_LO:
			info.prInfo->maxSupportedPacketBandwidthNtb =
				RttBw::BW_160MHZ;
			info.prInfo->maxSupportedPreambleNtb =
				RttPreamble::HE;
			break;
		default:
			wpa_printf(MSG_ERROR, "PR: NTB format and bandwidth conversion failed,"
				" unknown format_bw: %d", static_cast<int>(format_bw));
			info.prInfo->maxSupportedPacketBandwidthNtb = RttBw::INVALID;
			info.prInfo->maxSupportedPreambleNtb = RttPreamble::INVALID;
	}
}
#endif

UsdServiceDiscoveryInfo createUsdServiceDiscoveryInfo(
		struct wpa_supplicant *wpa_s,
		enum nan_service_protocol_type srv_proto_type,
		int own_id, int peer_id, const u8 *peer_addr,
		bool fsd, const u8 *ssi, size_t ssi_len) {
	// TODO: Fill the matchFilter field in the AIDL struct
	UsdServiceDiscoveryInfo discoveryInfo;
	discoveryInfo.ownId = own_id;
	discoveryInfo.peerId = peer_id;
	discoveryInfo.peerMacAddress = macAddrToArray(peer_addr);
	discoveryInfo.protoType = convertUsdServiceProtoTypeToAidl(srv_proto_type);
	if (ssi != NULL) {
		discoveryInfo.serviceSpecificInfo = byteArrToVec(ssi, ssi_len);
	}
	discoveryInfo.isFsd = fsd;
#ifdef CONFIG_PR
	if (AidlManager::getInstance()->areAidlServiceAndClientAtLeastVersion(5)) {
		struct pr_device *dev = getPeerPrDevice(wpa_s->global->pr, peer_addr);
		if (dev) {
			discoveryInfo.prInfo.emplace();
			if (dev->pr_caps.device_name[0] != '\0') {
				discoveryInfo.prInfo->deviceName =
					misc_utils::charBufToString(dev->pr_caps.device_name);
				for (char &c : discoveryInfo.prInfo->deviceName) {
					if (!isprint(static_cast<unsigned char>(c))) {
						c = ' ';
					}
				}
			}
			// general ranging capabilities
			discoveryInfo.prInfo->isEdcaBasedRangingSupported = dev->pr_caps.edca_support;
			discoveryInfo.prInfo->isNtbNonSecureLtfRangingSupported = dev->pr_caps.ntb_support;
			discoveryInfo.prInfo->isNtbSecureLtfRangingSupported = dev->pr_caps.ntb_support &&
				dev->pr_caps.secure_he_ltf;
			discoveryInfo.prInfo->isUnauthenticatedPasnModeSupported = dev->pr_caps.pasn_type
				& (PR_PASN_DH19_UNAUTH | PR_PASN_DH20_UNAUTH);
			discoveryInfo.prInfo->isAuthenticatedPasnModeSupported = dev->pr_caps.pasn_type
				& (PR_PASN_DH19_AUTH | PR_PASN_DH20_AUTH);
			discoveryInfo.prInfo->is6GHzSupported = dev->pr_caps.support_6ghz;
			// EDCA capabilities
			discoveryInfo.prInfo->isEdcaBasedIstaRoleSupported = dev->edca_caps.ista_support;
			discoveryInfo.prInfo->isEdcaBasedRstaRoleSupported = dev->edca_caps.rsta_support;
			discoveryInfo.prInfo->maxNumTxAntennas = (
				dev->edca_caps.edca_hw_caps & EDCA_MAX_TX_ANTENNA_MASK) >> EDCA_MAX_TX_ANTENNA;
			discoveryInfo.prInfo->maxNumRxAntennas = (
				dev->edca_caps.edca_hw_caps & EDCA_MAX_RX_ANTENNA_MASK) >> EDCA_MAX_RX_ANTENNA;
			convertEdcaFormatAndBwToAidl(discoveryInfo,
					(enum edca_format_and_bw_value)((dev->edca_caps.edca_hw_caps &
						EDCA_FORMAT_AND_BW_MASK) >> EDCA_FORMAT_AND_BW));
			discoveryInfo.prInfo->isNtbIstaRoleSupported = dev->ntb_caps.ista_support;
			discoveryInfo.prInfo->isNtbRstaRoleSupported = dev->ntb_caps.rsta_support;
			convertNtbFormatAndBwToAidl(discoveryInfo,
					(enum ntb_format_and_bw_value)((dev->ntb_caps.ntb_hw_caps &
						NTB_FORMAT_AND_BW_MASK) >> NTB_FORMAT_AND_BW));
			if (dev->dik_valid) {
				discoveryInfo.peerDevIk.emplace();
				std::copy(dev->dik,
					dev->dik + DEVICE_IDENTITY_KEY_LEN,
					std::begin(discoveryInfo.peerDevIk->data));
			}
		}
	}
#endif
	return discoveryInfo;
}

UsdTerminateReasonCode convertUsdTerminateReasonCodeToAidl(nan_de_reason reason) {
	switch (reason) {
	case NAN_DE_REASON_TIMEOUT:
		return UsdTerminateReasonCode::TIMEOUT;
	case NAN_DE_REASON_USER_REQUEST:
		return UsdTerminateReasonCode::USER_REQUEST;
	case NAN_DE_REASON_FAILURE:
		return UsdTerminateReasonCode::FAILURE;
	default:
		return UsdTerminateReasonCode::UNKNOWN;
	}
}

void AidlManager::notifyAuthStatusCode(struct wpa_supplicant *wpa_s,
		u16 auth_type, u16 auth_transaction, u16 status_code)
{
	if (!wpa_s) return;
	std::string aidl_ifname = misc_utils::charBufToString(wpa_s->ifname);
	AssociationRejectionData aidl_assoc_reject_data{};

	// TODO If needed, expand for other authentication failures.
	if (wpa_s->drv_flags & WPA_DRIVER_FLAGS_SME && auth_type == WLAN_AUTH_SAE
			&& auth_transaction == 2 && status_code != WLAN_STATUS_SUCCESS) {
		if (wpa_s->current_ssid) {
			aidl_assoc_reject_data.ssid = std::vector<uint8_t>(
				wpa_s->current_ssid->ssid,
				wpa_s->current_ssid->ssid + wpa_s->current_ssid->ssid_len);
		}
		aidl_assoc_reject_data.bssid = macAddrToVec(wpa_s->pending_bssid);
		aidl_assoc_reject_data.statusCode = static_cast<StaIfaceStatusCode>(status_code);
		const std::function<
			ndk::ScopedAStatus(std::shared_ptr<ISupplicantStaIfaceCallback>)>
			func = std::bind(
			&ISupplicantStaIfaceCallback::onAssociationRejected,
			std::placeholders::_1, aidl_assoc_reject_data);
			callWithEachStaIfaceCallback(aidl_ifname, func);
	}
}

#ifdef MAINLINE_SUPPLICANT
#ifdef CONFIG_NAN
nan_defs::NanMatchInd createNanServiceMatchResult(
	int own_id, int peer_id, const u8* peer_addr, const u8* ssi, size_t ssi_len,
	const u8* match_filter, size_t match_filter_len,
	bool pairing_setup, bool pairing_cache, bool pairing_verification,
	u16 pbm, const u8* nonce, const u8* tag,
	int ranging_measurement_mm, int ranging_indication_type,
	bool peer_ranging_req)
{
	nan_defs::NanMatchInd nanMatchInfo;
	nanMatchInfo.discoverySessionId = own_id;
	nanMatchInfo.peerId = peer_id;
	nanMatchInfo.addr = macAddrToArray(peer_addr);
	if (ssi != NULL) {
		nanMatchInfo.serviceSpecificInfo = byteArrToVec(ssi, ssi_len);
	}
	if (match_filter != NULL && match_filter_len > 0) {
		nanMatchInfo.matchFilter = byteArrToVec(match_filter, match_filter_len);
	}
	nan_defs::NanPairingConfig nanPairingConfig;
	nanPairingConfig.enablePairingSetup = pairing_setup;
	nanPairingConfig.enablePairingCache = pairing_cache;
	nanPairingConfig.enablePairingVerification = pairing_verification;
	nanPairingConfig.supportedBootstrappingMethods = pbm;
	nanMatchInfo.peerPairingConfig = nanPairingConfig;
	if (nonce != NULL && tag != NULL) {
		nan_defs::NanIdentityResolutionAttribute nanIdentityResolutionAttribute;
		std::copy(nonce, nonce + DEVICE_IDENTITY_NONCE_LEN,
				  std::begin(nanIdentityResolutionAttribute.nonce));
		std::copy(tag, tag + DEVICE_IDENTITY_TAG_LEN,
				  std::begin(nanIdentityResolutionAttribute.tag));
		nanMatchInfo.peerNira = nanIdentityResolutionAttribute;
	}
	nanMatchInfo.rangingMeasurementInMm = ranging_measurement_mm;
	nanMatchInfo.rangingIndicationType = ranging_indication_type;
	nanMatchInfo.peerRequiresRanging = peer_ranging_req;
	return nanMatchInfo;
}

nan_defs::NanStatus convertNanTerminateReasonCodeToAidl(nan_de_reason reason)
{
	nan_defs::NanStatus ret;
	switch (reason) {
	case NAN_DE_REASON_USER_REQUEST:
		ret.status = nan_defs::NanStatus::NanStatusCode::SUCCESS;
		break;
	case NAN_DE_REASON_TIMEOUT:
	case NAN_DE_REASON_FAILURE:
	default:
		ret.status = nan_defs::NanStatus::NanStatusCode::INTERNAL_FAILURE;
	}
	return ret;
}

nan_defs::NanStatus convertNanReasonToAidl(enum nan_reason reason)
{
	nan_defs::NanStatus ret;
	switch (reason) {
	case NAN_REASON_RESOURCE_LIMITATION:
		ret.status = nan_defs::NanStatus::NanStatusCode::NO_RESOURCES_AVAILABLE;
		return ret;
	case NAN_REASON_INVALID_PARAMETERS:
		ret.status = nan_defs::NanStatus::NanStatusCode::INVALID_ARGS;
		return ret;
	case NAN_REASON_FTM_PARAMETERS_INCAPABLE:
		ret.status = nan_defs::NanStatus::NanStatusCode::NOT_SUPPORTED;
		return ret;
	default:
		ret.status = nan_defs::NanStatus::NanStatusCode::INTERNAL_FAILURE;
		return ret;
	}
}
#endif
#endif

void AidlManager::notifyNanServiceDiscovered(
	struct wpa_supplicant* wpa_s, enum nan_service_protocol_type srv_proto_type,
	int subscribe_id, int peer_publish_id, const u8* peer_addr, bool fsd,
	const u8* ssi, size_t ssi_len, const u8* match_filter, size_t match_filter_len,
	bool pairing_setup, bool pairing_cache, bool pairing_verification,
	u16 pbm, const u8* nonce, const u8* tag,
	int ranging_measurement_mm, int ranging_indication_type,
	bool peer_ranging_req)
{
	if (!wpa_s || !peer_addr)
		return;

#ifdef MAINLINE_SUPPLICANT
#ifdef CONFIG_NAN
	if (nan_iface_object_map_.find(wpa_s->ifname) !=
		nan_iface_object_map_.end()) {
		callWithEachNanIfaceCallback(
			misc_utils::charBufToString(wpa_s->ifname),
			std::bind(
			&NanIface::ISupplicantNanIfaceEventCallback::eventMatch,
			std::placeholders::_1,
			createNanServiceMatchResult(
				subscribe_id, peer_publish_id, peer_addr, ssi,
				ssi_len, match_filter, match_filter_len, pairing_setup,
				pairing_cache, pairing_verification, pbm, nonce, tag,
				ranging_measurement_mm, ranging_indication_type,
				peer_ranging_req)));
		return;
	}
#endif
#endif

	if (!areAidlServiceAndClientAtLeastVersion(4))
		return;

	if (p2p_iface_object_map_.find(wpa_s->ifname) !=
		p2p_iface_object_map_.end()) {
		// Notify service discovered event on P2P device interface.
		P2pUsdBasedServiceDiscoveryResultParams
			p2pServiceDiscoveryInfo =
			createP2pUsdBasedServiceDiscoveryResult(
				srv_proto_type, subscribe_id, peer_publish_id,
				peer_addr, ssi, ssi_len);
		callWithEachP2pIfaceCallback(
			misc_utils::charBufToString(wpa_s->ifname),
			std::bind(
			&ISupplicantP2pIfaceCallback::
				onUsdBasedServiceDiscoveryResult,
			std::placeholders::_1, p2pServiceDiscoveryInfo));
	} else {
		// Notify service discovered event on STA interface.
		UsdServiceDiscoveryInfo discoveryInfo =
			createUsdServiceDiscoveryInfo(wpa_s,
			srv_proto_type, subscribe_id, peer_publish_id,
			peer_addr, fsd, ssi, ssi_len);
		callWithEachStaIfaceCallback(
			misc_utils::charBufToString(wpa_s->ifname),
			std::bind(
			&ISupplicantStaIfaceCallback::onUsdServiceDiscovered,
			std::placeholders::_1, discoveryInfo));
	}
}

void AidlManager::notifyNanPublishReplied(
	struct wpa_supplicant* wpa_s, enum nan_service_protocol_type srv_proto_type,
	int publish_id, int peer_subscribe_id, const u8* peer_addr, const u8* ssi,
	size_t ssi_len)
{
	if (!wpa_s || !peer_addr)
		return;

	if (!areAidlServiceAndClientAtLeastVersion(4))
		return;

	if (p2p_iface_object_map_.find(wpa_s->ifname) !=
		p2p_iface_object_map_.end()) {
		P2pUsdBasedServiceDiscoveryResultParams p2pDiscoveryInfo =
			createP2pUsdBasedServiceDiscoveryResult(
				srv_proto_type, publish_id, peer_subscribe_id,
				peer_addr, ssi, ssi_len);
		callWithEachP2pIfaceCallback(
			misc_utils::charBufToString(wpa_s->ifname),
			std::bind(
			&ISupplicantP2pIfaceCallback::onUsdBasedServiceDiscoveryResult,
			std::placeholders::_1, p2pDiscoveryInfo));
		return;
	}
	UsdServiceDiscoveryInfo discoveryInfo = createUsdServiceDiscoveryInfo(
		wpa_s, srv_proto_type, publish_id, peer_subscribe_id, peer_addr,
		false /* fsd */, ssi, ssi_len);
	callWithEachStaIfaceCallback(
		misc_utils::charBufToString(wpa_s->ifname),
		std::bind(
		&ISupplicantStaIfaceCallback::onUsdPublishReplied,
		std::placeholders::_1, discoveryInfo));
}

void AidlManager::notifyNanMessageReceived(
	struct wpa_supplicant* wpa_s, int id, int peer_instance_id,
	const u8* peer_addr, const u8* message, size_t message_len)
{
	if (!wpa_s || !peer_addr)
		return;

#ifdef MAINLINE_SUPPLICANT
#ifdef CONFIG_NAN
	if (nan_iface_object_map_.find(wpa_s->ifname) !=
		nan_iface_object_map_.end()) {
		nan_defs::NanFollowupReceivedInd message_received_info;
		message_received_info.discoverySessionId = id;
		message_received_info.peerId = peer_instance_id;
		message_received_info.addr = macAddrToArray(peer_addr);
		if (message != NULL) {
			message_received_info.serviceSpecificInfo =
				byteArrToVec(message, message_len);
		}
		callWithEachNanIfaceCallback(
			misc_utils::charBufToString(wpa_s->ifname),
			std::bind(
			&NanIface::ISupplicantNanIfaceEventCallback::eventFollowupReceived,
			std::placeholders::_1, message_received_info));
		return;
	}
#endif
#endif

	if (!areAidlServiceAndClientAtLeastVersion(4))
		return;

	UsdMessageInfo messageInfo;
	messageInfo.ownId = id;
	messageInfo.peerId = peer_instance_id;
	messageInfo.peerMacAddress = macAddrToArray(peer_addr);
	messageInfo.message = byteArrToVec(message, message_len);

	callWithEachStaIfaceCallback(
		misc_utils::charBufToString(wpa_s->ifname),
		std::bind(
		&ISupplicantStaIfaceCallback::onUsdMessageReceived,
		std::placeholders::_1, messageInfo));
}

void AidlManager::notifyNanPublishTerminated(
	struct wpa_supplicant* wpa_s, int publish_id, enum nan_de_reason reason)
{
	if (!wpa_s)
		return;

#ifdef MAINLINE_SUPPLICANT
#ifdef CONFIG_NAN
	auto it = nan_iface_object_map_.find(wpa_s->ifname);
	if (it != nan_iface_object_map_.end() &&
		it->second->isDiscoveryTerminationIndicationEnabled()) {
		callWithEachNanIfaceCallback(
			misc_utils::charBufToString(wpa_s->ifname),
			std::bind(
			&NanIface::ISupplicantNanIfaceEventCallback::
				eventPublishTerminated,
			std::placeholders::_1, publish_id,
			convertNanTerminateReasonCodeToAidl(reason)));
		return;
	}
#endif
#endif

	if (!areAidlServiceAndClientAtLeastVersion(4))
		return;

	UsdTerminateReasonCode aidlReasonCode =
		convertUsdTerminateReasonCodeToAidl(reason);
	if (p2p_iface_object_map_.find(wpa_s->ifname) !=
		p2p_iface_object_map_.end()) {
		// Notify publish terminated event on P2P device interface.
		callWithEachP2pIfaceCallback(
			misc_utils::charBufToString(wpa_s->ifname),
			std::bind(
			&ISupplicantP2pIfaceCallback::
				onUsdBasedServiceAdvertisementTerminated,
			std::placeholders::_1, publish_id, aidlReasonCode));
	} else {
		// Notify publish terminated event on STA interface.
		callWithEachStaIfaceCallback(
			misc_utils::charBufToString(wpa_s->ifname),
			std::bind(
			&ISupplicantStaIfaceCallback::onUsdPublishTerminated,
			std::placeholders::_1, publish_id, aidlReasonCode));
	}
}

void AidlManager::notifyNanSubscribeTerminated(
	struct wpa_supplicant* wpa_s, int subscribe_id, enum nan_de_reason reason)
{
	if (!wpa_s)
		return;

#ifdef MAINLINE_SUPPLICANT
#ifdef CONFIG_NAN
	auto it = nan_iface_object_map_.find(wpa_s->ifname);
	if (it != nan_iface_object_map_.end() &&
		it->second->isDiscoveryTerminationIndicationEnabled()) {
		callWithEachNanIfaceCallback(
			misc_utils::charBufToString(wpa_s->ifname),
			std::bind(
			&NanIface::ISupplicantNanIfaceEventCallback::
				eventSubscribeTerminated,
			std::placeholders::_1, subscribe_id,
			convertNanTerminateReasonCodeToAidl(reason)));
		return;
	}
#endif
#endif

	if (!areAidlServiceAndClientAtLeastVersion(4))
		return;

	UsdTerminateReasonCode aidlReasonCode =
		convertUsdTerminateReasonCodeToAidl(reason);
	if (p2p_iface_object_map_.find(wpa_s->ifname) !=
		p2p_iface_object_map_.end()) {
		// Notify subscribe terminated event on P2P device interface.
		callWithEachP2pIfaceCallback(
			misc_utils::charBufToString(wpa_s->ifname),
			std::bind(
			&ISupplicantP2pIfaceCallback::
				onUsdBasedServiceDiscoveryTerminated,
			std::placeholders::_1, subscribe_id, aidlReasonCode));
	} else {
		// Notify subscribe terminated event on STA interface.
		callWithEachStaIfaceCallback(
			misc_utils::charBufToString(wpa_s->ifname),
			std::bind(
			&ISupplicantStaIfaceCallback::onUsdSubscribeTerminated,
			std::placeholders::_1, subscribe_id, aidlReasonCode));
	}
}

void AidlManager::notifyRttContinuousRangingResultEvent(struct wpa_supplicant *wpa_s,
	const void *result)
{
	if (!wpa_s || !result)
		return;

	if (!areAidlServiceAndClientAtLeastVersion(5))
		return;

	int cmdId = SupplicantWifiRttController::getCurrentCmdId();
	if (cmdId < 0) {
		return;
	}

	RttResult outputResult;
	const struct wpa_event_data::peer_measurement_result *res =
		(const struct wpa_event_data::peer_measurement_result *)result;
	outputResult.addr = macAddrToArray(res->addr);
	outputResult.burstNum = res->ftm.burst_index;
	outputResult.measurementNumber = res->ftm.num_ftmr_attempts;
	outputResult.successNumber = res->ftm.num_ftmr_successes;
	outputResult.numberPerBurstPeer = static_cast<int8_t>(res->ftm.ftms_per_burst);
	outputResult.status = convertRttResultStatusToAidl(res->status);
	outputResult.type = (res->ftm.preamble & BIT(WPA_PR_PREAMBLE_HE)) ?
		RttType::TWO_SIDED_11AZ_NTB_SECURE : RttType::TWO_SIDED_11MC;
	outputResult.rssi = -res->ftm.rssi_avg;
	outputResult.rssiSpread = res->ftm.rssi_spread;
	outputResult.rttPs = res->ftm.rtt_avg;
	outputResult.rttSdPs = static_cast<int64_t>(sqrt(res->ftm.rtt_variance));
	outputResult.rttSpreadPs = res->ftm.rtt_spread;
	outputResult.distanceMm = static_cast<int32_t>(res->ftm.dist_avg);
	outputResult.distanceSdMm = static_cast<int32_t>(sqrt(res->ftm.dist_variance));
	outputResult.distanceSpreadMm = static_cast<int32_t>(res->ftm.dist_spread);
	outputResult.timestampUs = res->host_time / 1000;
	outputResult.burstDurationMs = res->ftm.burst_duration;
	outputResult.negotiatedBurstNum = (res->ftm.num_bursts_exp < 31) ?
		(1 << res->ftm.num_bursts_exp) : 0;

	// NTB specific fields
	outputResult.numNtbRepetitionsPerMeasurement = static_cast<int8_t>(res->ftm.ftms_per_burst);
	outputResult.i2rTxLtfRepetitionCount = static_cast<int8_t>(res->ftm.tx_ltf_repetition_count);
	outputResult.r2iTxLtfRepetitionCount = static_cast<int8_t>(res->ftm.rx_ltf_repetition_count);
	outputResult.ntbMinMeasurementTimeIn100Us = res->ftm.min_time_between_measurements;
	outputResult.ntbMaxMeasurementTimeIn10Ms = res->ftm.max_time_between_measurements;
	outputResult.numTxSpatialStreams = static_cast<int8_t>(res->ftm.num_tx_spatial_streams);
	outputResult.numRxSpatialStreams = static_cast<int8_t>(res->ftm.num_rx_spatial_streams);
	outputResult.nominalTimeMs = res->ftm.nominal_time;
	outputResult.availabilityWindowTimeMs = res->ftm.availability_window;
	outputResult.isDelayedLmrEnabled = (res->ftm.is_delayed_lmr != 0);

	// Preamble and Bandwidth
	outputResult.packetBw = convertNl80211BwToAidl(res->ftm.band_width);

	// LCI/LCR
	if (res->ftm.lci && res->ftm.lci_len > 0) {
		outputResult.lci.id = 70;  // Measurement Report
		outputResult.lci.data.assign(res->ftm.lci, res->ftm.lci + res->ftm.lci_len);
	}
	if (res->ftm.civicloc && res->ftm.civicloc_len > 0) {
		outputResult.lcr.id = 70;  // Measurement Report
		outputResult.lcr.data.assign(res->ftm.civicloc, res->ftm.civicloc +
				res->ftm.civicloc_len);
	}

#ifdef CONFIG_PR
	// PASN related fields from wpa_s->global->pr->pr_pasn_params if available
	if (wpa_s->global->pr && wpa_s->global->pr->pr_pasn_params) {
		struct pr_pasn_ranging_params *params = wpa_s->global->pr->pr_pasn_params;
		if (os_memcmp(params->peer_addr, res->addr, ETH_ALEN) == 0) {
			outputResult.isSecureLtfEnabled =
				(params->ranging_type == PR_NTB_SECURE_LTF_BASED_RANGING);	
			int64_t baseAkm = static_cast<int64_t>(KeyMgmtMask::PASN);
			if (params->auth_mode == PR_PASN_AUTH_MODE_SAE ||
				params->auth_mode == PR_PASN_AUTH_MODE_PMK) {
				baseAkm = static_cast<int64_t>(KeyMgmtMask::SAE);
			}
			outputResult.baseAkm = baseAkm;
		}
	}
#endif

	std::vector<RttResult> results = {outputResult};
	const char *ifname = (wpa_s->nan_mgmt && wpa_s->parent) ? wpa_s->parent->ifname : wpa_s->ifname;
	callWithEachWifiRttControllerEventCallback(
		misc_utils::charBufToString(ifname),
		std::bind(
		&ISupplicantWifiRttControllerEventCallback::
			onResults,
		std::placeholders::_1, cmdId, results));
}

void AidlManager::notifyRttContinuousRangingStatusChangedEvent(struct wpa_supplicant *wpa_s,
		enum wpas_continuous_ranging_status_code status)
{
	if (!wpa_s)
		return;

	if (!areAidlServiceAndClientAtLeastVersion(5))
		return;

	int cmdId = SupplicantWifiRttController::getCurrentCmdId();
	if (cmdId < 0) {
		return;
	}

	const char *ifname = (wpa_s->nan_mgmt && wpa_s->parent) ? wpa_s->parent->ifname : wpa_s->ifname;
	callWithEachWifiRttControllerEventCallback(
		misc_utils::charBufToString(ifname),
		std::bind(
		&ISupplicantWifiRttControllerEventCallback::
			onContinuousRangingStatusChanged,
		std::placeholders::_1, cmdId,
		static_cast<ContinuousRangingStatusCode>(status)));
}

static ContinuousRangingTerminateReasonCode convert_rtt_terminated_reason_to_aidl(
	u32 status)
{
	switch (status) {
		case PR_SESSION_END_TIMEOUT:
			return ContinuousRangingTerminateReasonCode::TIMEOUT;
		case PR_SESSION_END_NEG_FAILED:
			return ContinuousRangingTerminateReasonCode::PR_RANGE_NEG_FAILED;
		case PR_SESSION_END_PEER_COMPLETE:
			return ContinuousRangingTerminateReasonCode::RECEIVED_RTT_TERMINATE;
		case PR_SESSION_END_USER_ABORT:
			return ContinuousRangingTerminateReasonCode::USER_REQUEST;
		default:
			return ContinuousRangingTerminateReasonCode::UNKNOWN;
	}
}

void AidlManager::notifyRttContinuousRangingTerminatedEvent(struct wpa_supplicant *wpa_s,
		u32 reason)
{
	if (!wpa_s)
		return;

	if (!areAidlServiceAndClientAtLeastVersion(5))
		return;

	int cmdId = SupplicantWifiRttController::getCurrentCmdId();
	if (cmdId < 0) {
		return;
	}
	SupplicantWifiRttController::setCurrentCmdId(-1);

	const char *ifname = (wpa_s->nan_mgmt && wpa_s->parent) ? wpa_s->parent->ifname : wpa_s->ifname;
	callWithEachWifiRttControllerEventCallback(
		misc_utils::charBufToString(ifname),
		std::bind(
		&ISupplicantWifiRttControllerEventCallback::
			onContinuousRangingTerminated,
		std::placeholders::_1, cmdId,
		convert_rtt_terminated_reason_to_aidl(reason)));
}

#ifdef MAINLINE_SUPPLICANT
#ifdef CONFIG_NAN
void AidlManager::notifyNanClusterEvent(
	struct wpa_supplicant* wpa_s, u8 new_cluster, const u8* peer_addr)
{
	if (!wpa_s || !peer_addr)
		return;

	nan_defs::NanClusterEventInd cluster_event_info;
	auto it = nan_iface_object_map_.find(wpa_s->ifname);
	if (it == nan_iface_object_map_.end()) {
		return;
	}

	cluster_event_info.addr = macAddrToArray(peer_addr);
	if (new_cluster == kNanClusterStarted) {
		cluster_event_info.eventType = nan_defs::NanClusterEventType::STARTED_CLUSTER;
	} else if (new_cluster == kNanClusterJoined) {
		cluster_event_info.eventType = nan_defs::NanClusterEventType::JOINED_CLUSTER;
	} else if (new_cluster == kNanDiscoveryMacAddressChanged) {
		cluster_event_info.eventType = nan_defs::NanClusterEventType::DISCOVERY_MAC_ADDRESS_CHANGED;
	} else {
		return;
	}
	callWithEachNanIfaceCallback(
		misc_utils::charBufToString(wpa_s->ifname),
		std::bind(
		&NanIface::ISupplicantNanIfaceEventCallback::eventClusterEvent,
		std::placeholders::_1, cluster_event_info));
}

void AidlManager::notifyNanMatchExpired(
	struct wpa_supplicant* wpa_s, int subscribe_id, int peer_publish_id)
{
	if (!wpa_s)
		return;
	callWithEachNanIfaceCallback(
		misc_utils::charBufToString(wpa_s->ifname),
		std::bind(
		&NanIface::ISupplicantNanIfaceEventCallback::eventMatchExpired,
		std::placeholders::_1, subscribe_id, peer_publish_id));
}

void AidlManager::notifyNanTransmitFollowup(
	struct wpa_supplicant* wpa_s, int cmd_id, u8 status_code)
{
	if (!wpa_s)
		return;
	nan_defs::NanStatus ret;
	ret.status = (status_code == 0 ? nan_defs::NanStatus::NanStatusCode::SUCCESS : nan_defs::NanStatus::NanStatusCode::NO_OTA_ACK);
	auto it = nan_iface_object_map_.find(wpa_s->ifname);
	if (it != nan_iface_object_map_.end() &&
		it->second->isFollowupReceivedIndicationEnabled()) {
		callWithEachNanIfaceCallback(
			misc_utils::charBufToString(wpa_s->ifname),
			std::bind(
			&NanIface::ISupplicantNanIfaceEventCallback::eventTransmitFollowup,
			std::placeholders::_1, cmd_id, ret));
	}
}

static int translateBootstrappingMethod(int method) {
	static const std::map<int, nan_defs::NanBootstrappingMethod> method_map = {
		{1 << 0, nan_defs::NanBootstrappingMethod::OPPORTUNISTIC_MASK},
		{1 << 1, nan_defs::NanBootstrappingMethod::PIN_CODE_DISPLAY_MASK},
		{1 << 2, nan_defs::NanBootstrappingMethod::PASSPHRASE_DISPLAY_MASK},
		{1 << 3, nan_defs::NanBootstrappingMethod::QR_DISPLAY_MASK},
		{1 << 4, nan_defs::NanBootstrappingMethod::NFC_TAG_MASK},
		{1 << 5, nan_defs::NanBootstrappingMethod::PIN_CODE_KEYPAD_MASK},
		{1 << 6, nan_defs::NanBootstrappingMethod::PASSPHRASE_KEYPAD_MASK},
		{1 << 7, nan_defs::NanBootstrappingMethod::QR_SCAN_MASK},
		{1 << 8, nan_defs::NanBootstrappingMethod::NFC_READER_MASK},
		{1 << 14, nan_defs::NanBootstrappingMethod::SERVICE_MANAGED_MASK},
		{1 << 15, nan_defs::NanBootstrappingMethod::HANDSHAKE_SKIPPED_MASK},
	};

	auto it = method_map.find(method);
	if (it != method_map.end()) {
		return static_cast<int>(it->second);
	}
	return -1;
}

void AidlManager::notifyNanBootstrappingRequestEvent(struct wpa_supplicant *wpa_s,
	int discovery_id, int peer_id, const u8* peer_nmi_addr,
	int bootstrapping_id, int bootstrapping_method,
	const u8* ssi, size_t ssi_len)
{
	if (!wpa_s || !peer_nmi_addr) {
		return;
	}
	if (nan_iface_object_map_.find(wpa_s->ifname) !=
		nan_iface_object_map_.end()) {
		nan_defs::NanBootstrappingRequestInd request_ind;
		request_ind.discoverySessionId = discovery_id;
		request_ind.peerId = peer_id;
		request_ind.peerDiscMacAddr = macAddrToArray(peer_nmi_addr);
		request_ind.bootstrappingInstanceId = bootstrapping_id;
		int request_method = translateBootstrappingMethod(bootstrapping_method);
		if (request_method == -1) {
			wpa_printf(
				MSG_ERROR,
				"Error translating bootstrapping method.");
			return;
		}
		request_ind.requestBootstrappingMethod =
			static_cast<nan_defs::NanBootstrappingMethod>(request_method);
		if (ssi != NULL && ssi_len > 0) {
			request_ind.serviceSpecificInfo = byteArrToVec(ssi, ssi_len);
		}

		callWithEachNanIfaceCallback(
			misc_utils::charBufToString(wpa_s->ifname),
			std::bind(
			&NanIface::ISupplicantNanIfaceEventCallback::eventBootstrappingRequest,
			std::placeholders::_1, request_ind)
		);
	}
}

void AidlManager::notifyNanBootstrappingConfirmEvent(struct wpa_supplicant *wpa_s,
	int handle, int bootstrapping_id, const u8* peer_nmi_addr, bool success,
	u8 reason, const u8 *cookie, size_t cookie_size, int bootstrapping_method)
{
	if (!wpa_s) {
		return;
	}
	if (nan_iface_object_map_.find(wpa_s->ifname) !=
		nan_iface_object_map_.end()) {
		nan_defs::NanBootstrappingConfirmInd confirm_ind;
		confirm_ind.discoverySessionId = handle;
		int method = translateBootstrappingMethod(bootstrapping_method);
		if (method == -1) {
			wpa_printf(MSG_ERROR, "Fail to translate bootstrapping method %d",
					bootstrapping_method);
			confirm_ind.bootstrappingMethod =
				static_cast<nan_defs::NanBootstrappingMethod>(0);
		} else {
			confirm_ind.bootstrappingMethod =
				static_cast<nan_defs::NanBootstrappingMethod>(method);
		}
		confirm_ind.bootstrappingInstanceId = bootstrapping_id;
		confirm_ind.peerDiscMacAddr = macAddrToArray(peer_nmi_addr);
		confirm_ind.responseCode = success ?
			nan_defs::NanBootstrappingConfirmInd::NanBootstrappingResponseCode::REQUEST_ACCEPT :
			nan_defs::NanBootstrappingConfirmInd::NanBootstrappingResponseCode::REQUEST_REJECT;
		if (!success) {
			confirm_ind.failureReasonCode =
				convertNanReasonToAidl(static_cast<enum nan_reason>(reason));
		}
		if (cookie_size > 0 && cookie) {
			confirm_ind.cookie = byteArrToVec(cookie, cookie_size);
		}

		callWithEachNanIfaceCallback(
			misc_utils::charBufToString(wpa_s->ifname),
			std::bind(
			&NanIface::ISupplicantNanIfaceEventCallback::eventBootstrappingConfirm,
			std::placeholders::_1, confirm_ind));
	}
}

void AidlManager::notifyNanPairingRequestEvent(struct wpa_supplicant *wpa_s,
	int discovery_id, int peer_id, const u8* peer_nmi_addr,
	int pairing_id, bool is_setup, bool is_npk_cache_enabled, const u8* nonce,
	const u8* tag)
{
	if (!wpa_s || !peer_nmi_addr) {
		return;
	}
	if (nan_iface_object_map_.find(wpa_s->ifname) !=
		nan_iface_object_map_.end()) {
		nan_defs::NanPairingRequestInd request_ind;

		request_ind.discoverySessionId = discovery_id;
		request_ind.peerId = peer_id;
		request_ind.peerDiscMacAddr = macAddrToArray(peer_nmi_addr);
		request_ind.pairingInstanceId = pairing_id;
		request_ind.requestType = is_setup ?
			nan_defs::NanPairingRequestType::NAN_PAIRING_SETUP :
			nan_defs::NanPairingRequestType::NAN_PAIRING_VERIFICATION;
		request_ind.enablePairingCache = is_npk_cache_enabled;
		if (nonce && tag) {
			std::array<uint8_t, kNiraNonceLenBytes> arr_nonce;
			std::copy(nonce, nonce + kNiraNonceLenBytes, std::begin(arr_nonce));
			request_ind.peerNira.nonce = arr_nonce;
			std::array<uint8_t, kNiraTagLenBytes> arr_tag;
			std::copy(tag, tag + kNiraTagLenBytes, std::begin(arr_tag));
			request_ind.peerNira.tag = arr_tag;
		}

		callWithEachNanIfaceCallback(
			misc_utils::charBufToString(wpa_s->ifname),
			std::bind(
			&NanIface::ISupplicantNanIfaceEventCallback::eventPairingRequest,
			std::placeholders::_1, request_ind));
	}
}

static nan_defs::NanPairingRequestType convertIntToNanPairingRequestType(int request_type) {
	switch (request_type) {
		case 0:
			return nan_defs::NanPairingRequestType::NAN_PAIRING_SETUP;
		case 1:
			return nan_defs::NanPairingRequestType::NAN_PAIRING_VERIFICATION;
		default:
			return nan_defs::NanPairingRequestType::NAN_PAIRING_UNSPECIFIED_REQUEST_TYPE;
	}
}

void AidlManager::notifyNanPairingConfirmEvent(struct wpa_supplicant *wpa_s,
	int pairing_id, bool success, u8 reason, int request_type,
	bool is_npk_cache_enabled)
{
	if (!wpa_s) {
		return;
	}

	if (nan_iface_object_map_.find(wpa_s->ifname) !=
		nan_iface_object_map_.end()) {
		nan_defs::NanPairingConfirmInd confirm_ind;

		confirm_ind.pairingInstanceId = pairing_id;
		confirm_ind.pairingSuccess = success;
		if (!success) {
			confirm_ind.status =
				convertNanReasonToAidl(static_cast<enum nan_reason>(reason));
		}
		confirm_ind.requestType = convertIntToNanPairingRequestType(request_type);
		confirm_ind.enablePairingCache = is_npk_cache_enabled;

		callWithEachNanIfaceCallback(
			misc_utils::charBufToString(wpa_s->ifname),
			std::bind(
			&NanIface::ISupplicantNanIfaceEventCallback::eventPairingConfirm,
			std::placeholders::_1, confirm_ind));
	}
}

void AidlManager::notifyPairingSecurityAssociationReceivedEvent(struct wpa_supplicant* wpa_s,
		const u8 *peer_nik, int nik_len, int cipher_ver, int akmp,
		const u8 *npk, int npk_len, int peer_nik_lifetime, int identity_id,
		int cipher, int discovery_session_id, int pairing_id)
{
	if (!wpa_s || !peer_nik || !npk || nik_len > kNikLenBytes || npk_len > kNpkLenBytes) {
		return;
	}

	if (nan_iface_object_map_.find(wpa_s->ifname) !=
		nan_iface_object_map_.end() && peer_nik && npk) {
		nan_defs::NpkSecurityAssociation npksa;
		std::array<uint8_t, kNikLenBytes> arr_peer_nik;
		std::copy(peer_nik, peer_nik + nik_len, std::begin(arr_peer_nik));
		npksa.peerNanIdentityKey = arr_peer_nik;
		npksa.peerNanIdentityKeyLifetimeSec = peer_nik_lifetime;
#ifdef CONFIG_NAN
		std::array<uint8_t, kNikLenBytes> arr_local_nik;
		std::copy(wpa_s->nan->cfg->nik, wpa_s->nan->cfg->nik + kNikLenBytes,
			std::begin(arr_local_nik));
		npksa.localNanIdentityKey = arr_local_nik;
		npksa.localNanIdentityKeyLifetimeSec = wpa_s->nan->cfg->nik_lifetime;
#endif
		std::array<uint8_t, kNpkLenBytes> arr_npk;
		std::copy(npk, npk + npk_len, std::begin(arr_npk));
		npksa.npk = arr_npk;
		if (akmp == WPA_KEY_MGMT_PASN) {
			npksa.akm = nan_defs::NanPairingAkm::PASN;
		} else if (akmp == WPA_KEY_MGMT_SAE) {
			npksa.akm = nan_defs::NanPairingAkm::SAE;
		} else {
			wpa_printf(MSG_ERROR, "Invalid AKM type in pairing confirm event");
			return;
		}
		if (cipher_ver != NAN_NIRA_CIPHER_VER_128) {
			wpa_printf(MSG_ERROR, "Invalid NIRA cipher version %d", cipher_ver);
			return;
		}
		npksa.cipherType = cipher == WPA_CIPHER_CCMP
				? nan_defs::NanCipherSuiteType::PUBLIC_KEY_PASN_128_MASK
				: nan_defs::NanCipherSuiteType::PUBLIC_KEY_PASN_256_MASK;

		callWithEachNanIfaceCallback(
			misc_utils::charBufToString(wpa_s->ifname),
			std::bind(
			&NanIface::ISupplicantNanIfaceEventCallback::eventPairingSecurityAssociationReceived,
			std::placeholders::_1, discovery_session_id, pairing_id, npksa));
	}
}

static std::string bytesToHexString(const uint8_t* data, size_t len) {
	if (!data || len == 0) {
		return "";
	}
	char buf[3];
	std::string res = "";
	for (size_t i = 0; i < len; ++i) {
		snprintf(buf, sizeof(buf), "%02x", data[i]);
		res += buf;
	}
	return res;
}

static std::vector<::aidl::android::system::wifi::mainline_supplicant::NanSchedule> convertPeerSchedules(
	const struct nan_peer_schedule* sched, const struct nan_peer_potential_avail* pot)
{
	constexpr int32_t kNanBandUnknown = -1;
	std::vector<::aidl::android::system::wifi::mainline_supplicant::NanSchedule> peer_schedule;
	if (sched) {
		for (int i = 0; i < sched->n_maps && i < NAN_MAX_MAPS; i++) {
			::aidl::android::system::wifi::mainline_supplicant::NanSchedule aidl_sched;
			aidl_sched.mapId = sched->maps[i].map_id;

			for (int j = 0; j < sched->maps[i].n_chans && j < NAN_MAX_CHAN_ENTRIES; j++) {
				const auto& chan = sched->maps[i].chans[j];
				::aidl::android::system::wifi::mainline_supplicant::ScheduleBitmap bitmap;
				bitmap.slotsBitmap = bytesToHexString(chan.tbm.bitmap, chan.tbm.len);
				bitmap.isFrequencySet = true;
				bitmap.channelFrequency = chan.chan.freq;
				if (chan.chan.freq >= 2412 && chan.chan.freq <= 2484) {
					bitmap.band = nan_defs::NanBandIndex::NAN_BAND_24GHZ;
				} else if (chan.chan.freq >= 5180 && chan.chan.freq <= 5885) {
					bitmap.band = nan_defs::NanBandIndex::NAN_BAND_5GHZ;
				} else if (chan.chan.freq >= 5950) {
					bitmap.band = nan_defs::NanBandIndex::NAN_BAND_6GHZ;
				} else {
					bitmap.band = static_cast<nan_defs::NanBandIndex>(kNanBandUnknown);
				}

				bitmap.preference = 0;

				aidl_sched.committedSchedule.push_back(bitmap);

			}
			peer_schedule.push_back(aidl_sched);
		}
	}
	if (pot) {
		if (peer_schedule.empty()) {
			::aidl::android::system::wifi::mainline_supplicant::NanSchedule new_sched;
			new_sched.mapId = 1;
			peer_schedule.push_back(new_sched);
		}
		if (peer_schedule.size() == 1) {
			peer_schedule[0].mapId = 1;
		}

		auto add_potential_schedule = [&](const ::aidl::android::system::wifi::mainline_supplicant::ScheduleBitmap& bitmap) {
			if (peer_schedule.size() == 1) {
				peer_schedule[0].potentialSchedule.push_back(bitmap);
				return;
			}
			int target_map_id = (bitmap.band == nan_defs::NanBandIndex::NAN_BAND_24GHZ) ? 0 : 1;
			auto it = std::find_if(peer_schedule.begin(), peer_schedule.end(),
				[target_map_id](const auto& s) { return s.mapId == target_map_id; });
			if (it != peer_schedule.end()) {
				it->potentialSchedule.push_back(bitmap);
			} else if (target_map_id < static_cast<int>(peer_schedule.size())) {
				peer_schedule[target_map_id].potentialSchedule.push_back(bitmap);
			} else {
				peer_schedule[0].potentialSchedule.push_back(bitmap);
			}
		};

		for (unsigned int i = 0; i < pot->n_maps && i < NAN_MAX_MAPS; i++) {
			const auto& entry = pot->maps[i];
			for (int j = 0; j < entry.n_band_chan && j < NAN_MAX_CHAN_ENTRIES; j++) {
				::aidl::android::system::wifi::mainline_supplicant::ScheduleBitmap bitmap;
				bitmap.preference = entry.preference;

				if (entry.is_band) {
					bitmap.isFrequencySet = false;
					u8 b_id = entry.entries[j].band_id;
					if (b_id == NAN_BAND_ENTRY_2G) {
						bitmap.band = nan_defs::NanBandIndex::NAN_BAND_24GHZ;
					} else if (b_id == NAN_BAND_ENTRY_5G) {
						bitmap.band = nan_defs::NanBandIndex::NAN_BAND_5GHZ;
					} else if (b_id == NAN_BAND_ENTRY_6G) {
						bitmap.band = nan_defs::NanBandIndex::NAN_BAND_6GHZ;
					} else {
						bitmap.band = static_cast<nan_defs::NanBandIndex>(kNanBandUnknown);
					}
					add_potential_schedule(bitmap);
				} else {
					bitmap.isFrequencySet = true;
					u8 op = entry.entries[j].op_class;
					u16 c_bitmap = entry.entries[j].chan_bitmap;

					const struct oper_class_map *o = nullptr;
					for (int k = 0; global_op_class[k].op_class; k++) {
						if (global_op_class[k].op_class == op) {
							o = &global_op_class[k];
							break;
						}
					}
					if (o) {
						for (int bit = 0; bit < 16; bit++) {
							if (c_bitmap & (1 << bit)) {
								u8 chan = op_class_idx_to_chan(o, bit);
								if (chan) {
									int freq = ieee80211_chan_to_freq(nullptr, op, chan);
									if (freq > 0) {
										bitmap.channelFrequency = freq;
										if (freq >= 2412 && freq <= 2484) {
											bitmap.band = nan_defs::NanBandIndex::NAN_BAND_24GHZ;
										} else if (freq >= 5180 && freq <= 5885) {
											bitmap.band = nan_defs::NanBandIndex::NAN_BAND_5GHZ;
										} else if (freq >= 5950) {
											bitmap.band = nan_defs::NanBandIndex::NAN_BAND_6GHZ;
										} else {
											bitmap.band = static_cast<nan_defs::NanBandIndex>(kNanBandUnknown);
										}
										add_potential_schedule(bitmap);
									}
								}
							}
						}
					}
				}
			}
		}
	}
	return peer_schedule;
}

void AidlManager::notifyNanDataPathRequestEvent(struct wpa_supplicant *wpa_s,
	int discovery_id, const u8* peer_nmi_addr, const u8* init_ndi_addr, int ndp_id,
	bool security_required, const u8* app_info, size_t app_info_len,
	const struct nan_peer_schedule* sched, const struct nan_peer_potential_avail* pot)
{
	if (!wpa_s || !peer_nmi_addr || !init_ndi_addr) {
		return;
	}

	if (nan_iface_object_map_.find(wpa_s->ifname) !=
		nan_iface_object_map_.end()) {
		nan_defs::NanDataPathRequestInd request_ind;
		request_ind.discoverySessionId = discovery_id;
		request_ind.peerDiscMacAddr = macAddrToArray(peer_nmi_addr);
		request_ind.ndiInitMac = macAddrToArray(init_ndi_addr);
		request_ind.ndpInstanceId = ndp_id;
		request_ind.securityRequired = security_required;
		if (app_info && app_info_len > 0) {
			request_ind.appInfo = byteArrToVec(app_info, app_info_len);
		}
		request_ind.peerSchedule = convertPeerSchedules(sched, pot);


		callWithEachNanIfaceCallback(
			misc_utils::charBufToString(wpa_s->ifname),
			std::bind(&NanIface::ISupplicantNanIfaceEventCallback::eventDataPathRequest,
				std::placeholders::_1, request_ind));
	}
}

void AidlManager::notifyNanDataPathConfirmEvent(struct wpa_supplicant *wpa_s,
	int ndp_id, bool success, const u8* peer_ndi_addr, const u8* app_info,
	size_t app_info_len, u8 reason, const int* channel_freq_mhz, const int* bandwidth,
	const int* num_spatial_stream, size_t num_configs,
	const struct nan_peer_schedule* sched, const struct nan_peer_potential_avail* pot)
{
	if (!wpa_s || !peer_ndi_addr) {
		return;
	}

	if (nan_iface_object_map_.find(wpa_s->ifname) !=
		nan_iface_object_map_.end()) {
		nan_defs::NanDataPathConfirmInd confirm_ind;
		confirm_ind.ndpInstanceId = ndp_id;
		confirm_ind.dataPathSetupSuccess = success;
		if (!success) {
			confirm_ind.status =
				convertNanReasonToAidl(static_cast<enum nan_reason>(reason));
		}
		confirm_ind.peerNdiMacAddr = macAddrToArray(peer_ndi_addr);
		if (app_info && app_info_len > 0) {
			confirm_ind.appInfo = byteArrToVec(app_info, app_info_len);
		}
		std::vector<nan_defs::NanDataPathChannelInfo> channel_info;
		if (num_configs > 0 && (!channel_freq_mhz || !bandwidth || !num_spatial_stream)) {
			wpa_printf(MSG_ERROR, "Invalid channel info in data path confirm event");
			return;
		}
		for (size_t i = 0; i < num_configs; ++i) {
			nan_defs::NanDataPathChannelInfo info;
			info.channelFreqMhz = channel_freq_mhz[i];
			info.channelBandwidth = convertSupplicantChannelWidthToAidl(bandwidth[i]);
			info.numSpatialStreams = num_spatial_stream[i];
			channel_info.push_back(info);
		}
		confirm_ind.channelInfo = channel_info;
		confirm_ind.peerSchedule = convertPeerSchedules(sched, pot);
		callWithEachNanIfaceCallback(
			misc_utils::charBufToString(wpa_s->ifname),
			std::bind(
			&NanIface::ISupplicantNanIfaceEventCallback::eventDataPathConfirm,
			std::placeholders::_1, confirm_ind));
	}
}

void AidlManager::notifyNanDataPathScheduleUpdateEvent(struct wpa_supplicant *wpa_s,
	const u8* peer_nmi_addr, const int* channel_freq_mhz,
	const int* bandwidth, const int* num_spatial_stream, const int* ndp_ids,
	size_t num_configs)
{
	if (!wpa_s || !peer_nmi_addr || !ndp_ids) {
		return;
	}

	if (nan_iface_object_map_.find(wpa_s->ifname) !=
		nan_iface_object_map_.end()) {
		nan_defs::NanDataPathScheduleUpdateInd schedule_update_ind;
		schedule_update_ind.peerDiscoveryAddress = macAddrToArray(peer_nmi_addr);

		std::vector<nan_defs::NanDataPathChannelInfo> channel_info;
		if (num_configs > 0 && (!channel_freq_mhz || !bandwidth || !num_spatial_stream)) {
			wpa_printf(MSG_ERROR, "Invalid channel info in data path schedule update event");
			return;
		}
		for (size_t i = 0; i < num_configs; ++i) {
			nan_defs::NanDataPathChannelInfo info;
			info.channelFreqMhz = channel_freq_mhz[i];
			info.channelBandwidth = convertSupplicantChannelWidthToAidl(bandwidth[i]);
			info.numSpatialStreams = num_spatial_stream[i];
			channel_info.push_back(info);
		}
		schedule_update_ind.channelInfo = channel_info;
		schedule_update_ind.ndpInstanceIds.assign(ndp_ids, ndp_ids + num_configs);

		callWithEachNanIfaceCallback(
			misc_utils::charBufToString(wpa_s->ifname),
			std::bind(&NanIface::ISupplicantNanIfaceEventCallback::eventDataPathScheduleUpdate,
				std::placeholders::_1, schedule_update_ind));
	}
}

void AidlManager::notifyNanDataPathTerminatedEvent(struct wpa_supplicant *wpa_s, int ndp_id)
{
	if (!wpa_s) {
		return;
	}

	if (nan_iface_object_map_.find(wpa_s->ifname) !=
		nan_iface_object_map_.end()) {
		callWithEachNanIfaceCallback(
			misc_utils::charBufToString(wpa_s->ifname),
			std::bind(
			&NanIface::ISupplicantNanIfaceEventCallback::eventDataPathTerminated,
			std::placeholders::_1, ndp_id)
		);
	}
}

void AidlManager::notifyNanPeerScheduleUpdatedEvent(struct wpa_supplicant *wpa_s,
	const u8* peer_nmi_addr, const struct nan_peer_schedule* sched,
	const struct nan_peer_potential_avail* pot)
{
	if (!wpa_s || !peer_nmi_addr) {
		return;
	}

	if (nan_iface_object_map_.find(wpa_s->ifname) !=
		nan_iface_object_map_.end()) {
		std::vector<::aidl::android::system::wifi::mainline_supplicant::NanSchedule> peer_schedule =
			convertPeerSchedules(sched, pot);
		callWithEachNanIfaceCallback(
			misc_utils::charBufToString(wpa_s->ifname),
			std::bind(
			&NanIface::ISupplicantNanIfaceEventCallback::eventPeerScheduleUpdated,
			std::placeholders::_1, macAddrToArray(peer_nmi_addr), peer_schedule)
		);
	}
}

void AidlManager::notifyNanCapabilitiesResponse(
	const std::string ifname, const char16_t id, const nan_defs::NanStatus status,
	const nan_defs::NanCapabilities capabilities)
{
	callWithEachNanIfaceCallback(
		ifname,
		std::bind(
		&NanIface::ISupplicantNanIfaceEventCallback::notifyCapabilitiesResponse,
		std::placeholders::_1, id, status, capabilities));
}

void AidlManager::notifyNanConfigResponse(
	const std::string iface_name, const char16_t id, const nan_defs::NanStatus status)
{
	callWithEachNanIfaceCallback(
		iface_name,
		std::bind(
		&NanIface::ISupplicantNanIfaceEventCallback::notifyConfigResponse,
		std::placeholders::_1, id, status));
}

void AidlManager::notifyNanCreateDataInterfaceResponse(
	const std::string iface_name, const char16_t id, const nan_defs::NanStatus status)
{
	callWithEachNanIfaceCallback(
		iface_name, std::bind(
				&NanIface::ISupplicantNanIfaceEventCallback::
				notifyCreateDataInterfaceResponse,
				std::placeholders::_1, id, status));
}

void AidlManager::notifyNanDeleteDataInterfaceResponse(
	const std::string iface_name, const char16_t id, const nan_defs::NanStatus status)
{
	callWithEachNanIfaceCallback(
		iface_name, std::bind(
				&NanIface::ISupplicantNanIfaceEventCallback::
				notifyDeleteDataInterfaceResponse,
				std::placeholders::_1, id, status));
}

void AidlManager::notifyNanEnableResponse(
	const std::string iface_name, const char16_t id, const nan_defs::NanStatus status)
{
	callWithEachNanIfaceCallback(
		iface_name,
		std::bind(
		&NanIface::ISupplicantNanIfaceEventCallback::notifyEnableResponse,
		std::placeholders::_1, id, status));
}

void AidlManager::notifyNanDisableResponse(
	const std::string iface_name, const char16_t id, const nan_defs::NanStatus status)
{
	callWithEachNanIfaceCallback(
		iface_name,
		std::bind(
		&NanIface::ISupplicantNanIfaceEventCallback::notifyDisableResponse,
		std::placeholders::_1, id, status));
}

void AidlManager::notifyNanStartPublishResponse(
	const std::string iface_name, const char16_t id, const nan_defs::NanStatus status,
	const int8_t session_id)
{
	callWithEachNanIfaceCallback(
		iface_name,
		std::bind(
		&NanIface::ISupplicantNanIfaceEventCallback::notifyStartPublishResponse,
		std::placeholders::_1, id, status, session_id));
}

void AidlManager::notifyNanStartSubscribeResponse(
	const std::string iface_name, const char16_t id, const nan_defs::NanStatus status,
	const int8_t session_id)
{
	callWithEachNanIfaceCallback(
		iface_name,
		std::bind(
		&NanIface::ISupplicantNanIfaceEventCallback::notifyStartSubscribeResponse,
		std::placeholders::_1, id, status, session_id));
}

void AidlManager::notifyNanStopPublishResponse(
	const std::string iface_name, const char16_t id, const nan_defs::NanStatus status)
{
	callWithEachNanIfaceCallback(
		iface_name,
		std::bind(
		&NanIface::ISupplicantNanIfaceEventCallback::notifyStopPublishResponse,
		std::placeholders::_1, id, status));
}

void AidlManager::notifyNanStopSubscribeResponse(
	const std::string iface_name, const char16_t id, const nan_defs::NanStatus status)
{
	callWithEachNanIfaceCallback(
		iface_name,
		std::bind(
		&NanIface::ISupplicantNanIfaceEventCallback::notifyStopSubscribeResponse,
		std::placeholders::_1, id, status));
}

void AidlManager::notifyNanTransmitFollowupResponse(
	const std::string iface_name, const char16_t id, const nan_defs::NanStatus status)
{
	callWithEachNanIfaceCallback(
		iface_name, std::bind(
				&NanIface::ISupplicantNanIfaceEventCallback::
				notifyTransmitFollowupResponse,
				std::placeholders::_1, id, status));
}

void AidlManager::notifyNanInitiateBootstrappingResponse(
	const std::string iface_name, const char16_t id, const nan_defs::NanStatus status,
	const int32_t bootstrapping_id)
{
	callWithEachNanIfaceCallback(
		iface_name, std::bind(
			&NanIface::ISupplicantNanIfaceEventCallback::
			notifyInitiateBootstrappingResponse,
			std::placeholders::_1, id, status, bootstrapping_id
		));
}

void AidlManager::notifyNanRespondToBootstrappingIndicationResponse(
	const std::string iface_name, const char16_t id, const nan_defs::NanStatus status)
{
	callWithEachNanIfaceCallback(
		iface_name, std::bind(
			&NanIface::ISupplicantNanIfaceEventCallback::
			notifyRespondToBootstrappingIndicationResponse,
			std::placeholders::_1, id, status
		));
}

void AidlManager::notifyNanInitiatePairingResponse(
	const std::string iface_name, const char16_t id, const nan_defs::NanStatus status,
	const int32_t pairing_id)
{
	callWithEachNanIfaceCallback(
		iface_name, std::bind(
			&NanIface::ISupplicantNanIfaceEventCallback::
			notifyInitiatePairingResponse,
			std::placeholders::_1, id, status, pairing_id
		));
}

void AidlManager::notifyNanRespondToPairingIndicationResponse(
	const std::string iface_name, const char16_t id, const nan_defs::NanStatus status)
{
	callWithEachNanIfaceCallback(
		iface_name, std::bind(
			&NanIface::ISupplicantNanIfaceEventCallback::
			notifyRespondToPairingIndicationResponse,
			std::placeholders::_1, id, status
		));
}

void AidlManager::notifyNanTerminatePairingResponse(
	const std::string iface_name, const char16_t id, const nan_defs::NanStatus status)
{
	callWithEachNanIfaceCallback(
		iface_name, std::bind(
			&NanIface::ISupplicantNanIfaceEventCallback::
			notifyTerminatePairingResponse,
			std::placeholders::_1, id, status
		));
}

void AidlManager::notifyNanInitiateDataPathResponse(
	const std::string iface_name, const char16_t id, const nan_defs::NanStatus status,
	const int32_t ndp_id)
{
	callWithEachNanIfaceCallback(
		iface_name, std::bind(
			&NanIface::ISupplicantNanIfaceEventCallback::
			notifyInitiateDataPathResponse,
			std::placeholders::_1, id, status, ndp_id
		));
}

void AidlManager::notifyNanRespondToDataPathIndicationResponse(
	const std::string iface_name, const char16_t id, const nan_defs::NanStatus status)
{
	callWithEachNanIfaceCallback(
		iface_name, std::bind(
			&NanIface::ISupplicantNanIfaceEventCallback::
			notifyRespondToDataPathIndicationResponse,
			std::placeholders::_1, id, status
		));
}

void AidlManager::notifyNanTerminateDataPathResponse(
	const std::string iface_name, const char16_t id, const nan_defs::NanStatus status)
{
	callWithEachNanIfaceCallback(
		iface_name, std::bind(
			&NanIface::ISupplicantNanIfaceEventCallback::
			notifyTerminateDataPathResponse,
			std::placeholders::_1, id, status
		));
}
void AidlManager::notifyNanScheduleUpdateResponse(
	const std::string iface_name, const char16_t id, const nan_defs::NanStatus status)
{
	callWithEachNanIfaceCallback(
		iface_name, std::bind(
			&NanIface::ISupplicantNanIfaceEventCallback::
			notifyScheduleUpdated,
			std::placeholders::_1, id, status
		));
}
#else
void AidlManager::notifyNanClusterEvent(
	struct wpa_supplicant* wpa_s, u8 new_cluster, const u8* peer_addr) {}
void AidlManager::notifyNanMatchExpired(
	struct wpa_supplicant* wpa_s, int subscribe_id, int peer_publish_id) {}
void AidlManager::notifyNanTransmitFollowup(
	struct wpa_supplicant* wpa_s, int cmd_id, u8 status_code) {}
void AidlManager::notifyNanBootstrappingRequestEvent(struct wpa_supplicant *wpa_s,
	int discovery_id, int peer_id, const u8* peer_nmi_addr,
	int bootstrapping_id, int bootstrapping_method,
	const u8* ssi, size_t ssi_len) {}
void AidlManager::notifyNanBootstrappingConfirmEvent(struct wpa_supplicant *wpa_s,
	int handle, int bootstrapping_id, const u8* peer_nmi_addr, bool success, u8 reason,
	const u8 *cookie, size_t cookie_size, int bootstrapping_method) {}
void AidlManager::notifyNanPairingRequestEvent(struct wpa_supplicant *wpa_s,
	int discovery_id, int peer_id, const u8* peer_nmi_addr,
	int pairing_id, bool is_setup, bool is_npk_cache_enabled, const u8* nonce,
	const u8* tag) {}
void AidlManager::notifyNanPairingConfirmEvent(struct wpa_supplicant *wpa_s,
	int pairing_id, bool success, u8 status_code,
	int request_type, bool is_npk_cache_enabled) {}
void AidlManager::notifyPairingSecurityAssociationReceivedEvent(struct wpa_supplicant *wpa_s,
	const u8 *peer_nik, int nik_len, int cipher_ver, int akmp,
	const u8 *npk, int npk_len, int peer_nik_lifetime, int identity_id,
	int cipher, int discovery_session_id, int pairing_id) {}
void AidlManager::notifyNanDataPathRequestEvent(struct wpa_supplicant *wpa_s,
	int discovery_id, const u8* peer_nmi_addr, const u8* init_ndi_addr, int ndp_id,
	bool security_required, const u8* app_info, size_t app_info_len,
	const struct nan_peer_schedule* sched, const struct nan_peer_potential_avail* pot) {}
void AidlManager::notifyNanDataPathConfirmEvent(struct wpa_supplicant *wpa_s,
	int ndp_id, bool success, const u8* peer_ndi_addr, const u8* app_info,
	size_t app_info_len, u8 status_code, const int* channel_freq_mhz, const int* bandwidth,
	const int* num_spatial_stream, size_t num_configs,
	const struct nan_peer_schedule* sched, const struct nan_peer_potential_avail* pot) {}
void AidlManager::notifyNanDataPathScheduleUpdateEvent(struct wpa_supplicant *wpa_s,
	const u8* peer_nmi_addr, const int* channel_freq_mhz,
	const int* bandwidth, const int* num_spatial_stream, const int* ndp_ids,
	size_t num_configs) {}
void AidlManager::notifyNanDataPathTerminatedEvent(struct wpa_supplicant *wpa_s,
	int ndp_id) {}
void AidlManager::notifyNanCapabilitiesResponse(
	const std::string ifname, const char16_t id, const NanStatus status,
	const NanCapabilities capabilities) {}
void AidlManager::notifyNanConfigResponse(
	const std::string iface_name, const char16_t id, const NanStatus status) {}
void AidlManager::notifyNanCreateDataInterfaceResponse(
	const std::string iface_name, const char16_t id, const NanStatus status) {}
void AidlManager::notifyNanDeleteDataInterfaceResponse(
	const std::string iface_name, const char16_t id, const NanStatus status) {}
void AidlManager::notifyNanEnableResponse(
	const std::string iface_name, const char16_t id, const NanStatus status) {}
void AidlManager::notifyNanDisableResponse(
	const std::string iface_name, const char16_t id, const NanStatus status) {}
void AidlManager::notifyNanStartPublishResponse(
	const std::string iface_name, const char16_t id, const NanStatus status,
	const int8_t session_id) {}
void AidlManager::notifyNanStartSubscribeResponse(
	const std::string iface_name, const char16_t id, const NanStatus status,
	const int8_t session_id) {}
void AidlManager::notifyNanStopPublishResponse(
	const std::string iface_name, const char16_t id, const NanStatus status) {}
void AidlManager::notifyNanStopSubscribeResponse(
	const std::string iface_name, const char16_t id, const NanStatus status) {}
void AidlManager::notifyNanTransmitFollowupResponse(
	const std::string iface_name, const char16_t id, const NanStatus status) {}
void AidlManager::notifyNanInitiateBootstrappingResponse(
	const std::string iface_name, const char16_t id, const NanStatus status,
	const int8_t bootstrapping_id) {}
void AidlManager::notifyNanRespondToBootstrappingIndicationResponse(
	const std::string iface_name, const char16_t id, const NanStatus status) {}
void AidlManager::notifyNanInitiatePairingResponse(
	const std::string iface_name, const char16_t id, const NanStatus status,
	const int8_t pairing_id) {}
void AidlManager::notifyNanRespondToPairingIndicationResponse(
	const std::string iface_name, const char16_t id, const NanStatus status) {}
void AidlManager::notifyNanTerminatePairingResponse(
	const std::string iface_name, const char16_t id, const NanStatus status) {}
void AidlManager::notifyNanInitiateDataPathResponse(
	const std::string iface_name, const char16_t id, const NanStatus status,
	const int8_t ndp_id) {}
void AidlManager::notifyNanRespondToDataPathIndicationResponse(
	const std::string iface_name, const char16_t id, const NanStatus status) {}
void AidlManager::notifyNanTerminateDataPathResponse(
	const std::string iface_name, const char16_t id, const NanStatus status) {}
void AidlManager::notifyNanScheduleUpdateResponse(
	const std::string iface_name, const char16_t id, const NanStatus status) {}
void AidlManager::notifyNanPeerScheduleUpdatedEvent(struct wpa_supplicant *wpa_s,
	const u8* peer_nmi_addr, const struct nan_peer_schedule* sched,
	const struct nan_peer_potential_avail* pot) {}
#endif // CONFIG_NAN
#else
void AidlManager::notifyNanClusterEvent(
	struct wpa_supplicant* wpa_s, u8 new_cluster, const u8* peer_addr) {}
void AidlManager::notifyNanMatchExpired(
	struct wpa_supplicant* wpa_s, int subscribe_id, int peer_publish_id) {}
void AidlManager::notifyNanTransmitFollowup(
	struct wpa_supplicant* wpa_s, int cmd_id, u8 status_code) {}
void AidlManager::notifyNanBootstrappingRequestEvent(struct wpa_supplicant *wpa_s,
	int discovery_id, int peer_id, const u8* peer_nmi_addr,
	int bootstrapping_id, int bootstrapping_method,
	const u8* ssi, size_t ssi_len) {}
void AidlManager::notifyNanBootstrappingConfirmEvent(struct wpa_supplicant *wpa_s,
	int handle, int bootstrapping_id, const u8* peer_nmi_addr, bool success, u8 reason,
	const u8 *cookie, size_t cookie_size, int bootstrapping_method) {}
void AidlManager::notifyNanPairingRequestEvent(struct wpa_supplicant *wpa_s,
	int discovery_id, int peer_id, const u8* peer_nmi_addr,
	int pairing_id, bool is_setup, bool enable_cache, const u8* nonce,
	const u8* tag) {}
void AidlManager::notifyNanPairingConfirmEvent(struct wpa_supplicant *wpa_s,
	int pairing_id, bool success, u8 status_code,
	int request_type, bool is_npk_cache_enabled) {}
void AidlManager::notifyPairingSecurityAssociationReceivedEvent(struct wpa_supplicant *wpa_s,
	const u8 *peer_nik, int nik_len, int cipher_ver, int akmp,
	const u8 *npk, int npk_len, int peer_nik_lifetime, int identity_id,
	int cipher, int discovery_session_id,
	int pairing_id) {}
void AidlManager::notifyNanDataPathRequestEvent(struct wpa_supplicant *wpa_s,
	int discovery_id, const u8* peer_nmi_addr, const u8* init_ndi_addr, int ndp_id,
	bool security_required, const u8* app_info, size_t app_info_len,
	const struct nan_peer_schedule* sched, const struct nan_peer_potential_avail* pot) {}
void AidlManager::notifyNanDataPathConfirmEvent(struct wpa_supplicant *wpa_s,
	int ndp_id, bool success, const u8* peer_ndi_addr, const u8* app_info,
	size_t app_info_len, u8 status_code, const int* channel_freq_mhz, const int* bandwidth,
	const int* num_spatial_stream, size_t num_configs,
	const struct nan_peer_schedule* sched, const struct nan_peer_potential_avail* pot) {}
void AidlManager::notifyNanDataPathScheduleUpdateEvent(struct wpa_supplicant *wpa_s,
	const u8* peer_nmi_addr, const int* channel_freq_mhz,
	const int* bandwidth, const int* num_spatial_stream, const int* ndp_ids,
	size_t num_configs) {}
void AidlManager::notifyNanDataPathTerminatedEvent(struct wpa_supplicant *wpa_s,
	int ndp_id) {}
void AidlManager::notifyNanPeerScheduleUpdatedEvent(struct wpa_supplicant *wpa_s,
	const u8* peer_nmi_addr, const struct nan_peer_schedule* sched,
	const struct nan_peer_potential_avail* pot) {}
#endif // MAINLINE_SUPPLICANT

}  // namespace supplicant
}  // namespace wifi
}  // namespace hardware
}  // namespace android
}  // namespace aidl
