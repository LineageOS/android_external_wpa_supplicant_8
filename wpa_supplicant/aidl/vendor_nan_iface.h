/*
 * WPA Supplicant - Nan Iface Aidl interface
 * Copyright (c) 2026, Google Inc. All rights reserved.
 *
 * This software may be distributed under the terms of the BSD license.
 * See README for more details.
 */

#ifndef VENDOR_SUPPLICANT_NAN_IFACE_H
#define VENDOR_SUPPLICANT_NAN_IFACE_H

#include <aidl/android/hardware/wifi/supplicant/SupplicantStatusCode.h>
#include <aidl/android/hardware/wifi/supplicant/BnSupplicantNanIface.h>

#include <condition_variable>
#include <mutex>
#include <queue>
#include <thread>

extern "C"
{
#include "utils/common.h"
#include "utils/includes.h"
#include "wpa_supplicant_i.h"
#include "common/ieee802_11_common.h"
}

namespace aidl {
namespace android {
namespace hardware {
namespace wifi {
namespace supplicant {

using BnSupplicantNanIface = ::aidl::android::hardware::wifi::supplicant::BnSupplicantNanIface;

class VendorNanIface : public BnSupplicantNanIface
{
public:
	using ISupplicantNanIfaceEventCallback =
		::aidl::android::hardware::wifi::supplicant::ISupplicantNanIfaceEventCallback;
	using NanConfigRequest = ::aidl::android::hardware::wifi::supplicant::NanConfigRequest;
	using NanEnableRequest = ::aidl::android::hardware::wifi::supplicant::NanEnableRequest;
	using NanPublishRequest = ::aidl::android::hardware::wifi::supplicant::NanPublishRequest;
	using NanSubscribeRequest = ::aidl::android::hardware::wifi::supplicant::NanSubscribeRequest;
	using NanTransmitFollowupRequest =
		::aidl::android::hardware::wifi::supplicant::NanTransmitFollowupRequest;
	using NanBootstrappingRequest =
		::aidl::android::hardware::wifi::supplicant::NanBootstrappingRequest;
	using NanBootstrappingResponse =
		::aidl::android::hardware::wifi::supplicant::NanBootstrappingResponse;
	using NanPairingRequest =
		::aidl::android::hardware::wifi::supplicant::NanPairingRequest;
	using NanRespondToPairingIndicationRequest =
		::aidl::android::hardware::wifi::supplicant::NanRespondToPairingIndicationRequest;
	using NanInitiateDataPathRequest =
		::aidl::android::hardware::wifi::supplicant::NanInitiateDataPathRequest;
	using NanRespondToDataPathIndicationRequest =
		::aidl::android::hardware::wifi::supplicant::NanRespondToDataPathIndicationRequest;
	using NanTerminateDataPathRequest =
		::aidl::android::hardware::wifi::supplicant::NanTerminateDataPathRequest;
	using NanSchedule =
		::aidl::android::hardware::wifi::supplicant::NanSchedule;
	VendorNanIface(struct wpa_global* global, const std::string& ifname);
	~VendorNanIface() override;

	// Refer to |StaIface::invalidate()|.
	void invalidate();
	bool isValid();
	void enqueue(std::function<void()> task);
	bool isStartedClusterIndicationEnabled();
	bool isJoinedClusterIndicationEnabled();
	bool isDiscoveryTerminationIndicationEnabled();
	bool isMatchExpirationIndicationEnabled();
	bool isFollowupReceivedIndicationEnabled();

	::ndk::ScopedAStatus registerEventCallback(
		const std::shared_ptr<ISupplicantNanIfaceEventCallback>&
		in_callback) override;
	::ndk::ScopedAStatus getCapabilitiesRequest(int32_t in_cmdId) override;
	::ndk::ScopedAStatus configRequest(
		int32_t in_cmdId, const NanConfigRequest& in_request) override;
	::ndk::ScopedAStatus enableRequest(
		int32_t in_cmdId, const NanEnableRequest& in_msg1,
		const NanConfigRequest& in_msg2) override;
	::ndk::ScopedAStatus disableRequest(int32_t in_cmdId) override;
	::ndk::ScopedAStatus createDataInterfaceRequest(
		int32_t, const std::string& in_ifaceName,
		const std::array<uint8_t, 6>& macAddr) override;
	::ndk::ScopedAStatus deleteDataInterfaceRequest(
		int32_t, const std::string& in_ifaceName) override;
	::ndk::ScopedAStatus startPublishRequest(
		int32_t in_cmdId, const NanPublishRequest& in_msg) override;
	::ndk::ScopedAStatus stopPublishRequest(
		int32_t in_cmdId, int8_t in_sessionId) override;
	::ndk::ScopedAStatus startSubscribeRequest(
		int32_t in_cmdId, const NanSubscribeRequest& in_msg) override;
	::ndk::ScopedAStatus stopSubscribeRequest(
		int32_t in_cmdId, int8_t in_sessionId) override;
	::ndk::ScopedAStatus transmitFollowupRequest(
		int32_t in_cmdId,
		const NanTransmitFollowupRequest& in_msg) override;
	::ndk::ScopedAStatus initiateBootstrappingRequest(
		int32_t in_cmdId,
		const NanBootstrappingRequest& in_msg) override;
	::ndk::ScopedAStatus respondToBootstrappingIndicationRequest(
		int32_t in_cmdId,
		const NanBootstrappingResponse& in_msg) override;
	::ndk::ScopedAStatus initiatePairingRequest(
		int32_t in_cmdId,
		const NanPairingRequest& in_msg) override;
	::ndk::ScopedAStatus respondToPairingIndicationRequest(
		int32_t in_cmdId,
		const NanRespondToPairingIndicationRequest& in_msg) override;
	::ndk::ScopedAStatus terminatePairingRequest(
		int32_t in_cmdId,
		int32_t in_pairingInstanceId,
		const std::array<uint8_t, 6>& in_peerDiscMacAddr) override;
	::ndk::ScopedAStatus initiateDataPathRequest(
		int32_t in_cmdId,
		const NanInitiateDataPathRequest& in_msg) override;
	::ndk::ScopedAStatus respondToDataPathIndicationRequest(
		int32_t in_cmdId,
		const NanRespondToDataPathIndicationRequest& in_msg) override;
	::ndk::ScopedAStatus terminateDataPathRequest(
		int32_t in_cmdId,
		const NanTerminateDataPathRequest& in_msg) override;
	::ndk::ScopedAStatus setSchedule(
		int32_t in_cmdId,
		const std::vector<NanSchedule>& in_schedule) override;

private:
	::ndk::ScopedAStatus registerEventCallbackInternal(
		const std::shared_ptr<ISupplicantNanIfaceEventCallback>&
		in_callback);
	::ndk::ScopedAStatus getCapabilitiesRequestInternal(
		int32_t cmdId);
	::ndk::ScopedAStatus configRequestInternal(
		int32_t cmdId, const NanConfigRequest& request);
	::ndk::ScopedAStatus enableRequestInternal(
		int32_t cmdId, const NanEnableRequest& msg1,
		const NanConfigRequest& msg2);
	::ndk::ScopedAStatus disableRequestInternal(int32_t cmdId);
	::ndk::ScopedAStatus createDataInterfaceRequestInternal(
		int32_t, const std::string& ifaceName,
		const std::array<uint8_t, 6>& macAddr);
	::ndk::ScopedAStatus deleteDataInterfaceRequestInternal(
		int32_t, const std::string& ifaceName);
	::ndk::ScopedAStatus startPublishRequestInternal(
		int32_t cmdId, const NanPublishRequest& msg);
	::ndk::ScopedAStatus stopPublishRequestInternal(
		int32_t cmdId, int8_t sessionId);
	::ndk::ScopedAStatus startSubscribeRequestInternal(
		int32_t cmdId, const NanSubscribeRequest& msg);
	::ndk::ScopedAStatus stopSubscribeRequestInternal(
		int32_t cmdId, int8_t sessionId);
	::ndk::ScopedAStatus transmitFollowupRequestInternal(
		int32_t cmdId, const NanTransmitFollowupRequest& msg);
	::ndk::ScopedAStatus initiateBootstrappingRequestInternal(
		int32_t cmdId, const NanBootstrappingRequest& msg);
	::ndk::ScopedAStatus respondToBootstrappingIndicationRequestInternal(
		int32_t cmdId, const NanBootstrappingResponse& msg);
	::ndk::ScopedAStatus initiatePairingRequestInternal(
		int32_t cmdId, const NanPairingRequest& msg);
	::ndk::ScopedAStatus respondToPairingIndicationRequestInternal(
		int32_t cmdId,
		const NanRespondToPairingIndicationRequest& msg);
	::ndk::ScopedAStatus terminatePairingRequestInternal(
		int32_t cmdId, int32_t pairingInstanceId,
		const std::array<uint8_t, 6>& peerDiscMacAddr);
	::ndk::ScopedAStatus initiateDataPathRequestInternal(
		int32_t cmdId, const NanInitiateDataPathRequest& msg);
	::ndk::ScopedAStatus respondToDataPathIndicationRequestInternal(
		int32_t cmdId,
		const NanRespondToDataPathIndicationRequest& msg);
	::ndk::ScopedAStatus terminateDataPathRequestInternal(
		int32_t cmdId,
		const NanTerminateDataPathRequest& msg);
	::ndk::ScopedAStatus setScheduleInternal(
		int32_t in_cmdId,
		const std::vector<NanSchedule>& in_schedule);

	struct wpa_global* wpa_global_;
	// Name of the iface this aidl object controls
	const std::string ifname_;
	std::thread worker_thread_;
	std::mutex mutex_;
	std::condition_variable cv_;
	std::queue<std::function<void()>> task_queue_;
	bool stop_worker_ = false;
	bool is_valid_;
	bool started_cluster_indication_;
	bool joined_cluster_indication_;
	bool discovery_termination_indication_;
	bool match_expiration_indication_;
	bool followup_received_indication_;
};

}  // namespace supplicant
}  // namespace wifi
}  // namespace hardware
}  // namespace android
}  // namespace aidl

#endif	// VENDOR_SUPPLICANT_NAN_IFACE_H
