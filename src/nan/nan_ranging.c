/*
 * Wi-Fi Aware - NAN Ranging
 * Copyright (c) 2026, Google Inc. All rights reserved.
 *
 * This software may be distributed under the terms of the BSD license.
 * See README for more details.
 */

#include "includes.h"
#include "common.h"
#include "utils/eloop.h"
#include "utils/bitfield.h"
#include "common/ieee802_11_common.h"
#include "nan_i.h"
#include "nan.h"

#define NAN_RANGING_SETUP_TIMEOUT 5


static bool nan_intersect_time_bitmap(const struct nan_time_bitmap *a,
				      const struct nan_time_bitmap *b,
				      struct nan_time_bitmap *res)
{
	int i;

	if (a->duration != b->duration || a->period != b->period ||
	    a->offset != b->offset || a->len != b->len) {
		wpa_printf(MSG_DEBUG, "NAN: Time bitmap parameters mismatch");
		return false;
	}

	res->duration = a->duration;
	res->period = a->period;
	res->offset = a->offset;
	res->len = a->len;

	for (i = 0; i < a->len; i++) {
		res->bitmap[i] = a->bitmap[i] & b->bitmap[i];
	}

	/* Check if the intersection is non-empty */
	for (i = 0; i < a->len; i++) {
		if (res->bitmap[i])
			return true;
	}

	return false;
}


int nan_ranging_action_build(struct nan_data *nan, struct nan_peer *peer,
				enum nan_subtype subtype, struct wpabuf *buf)
{
	nan_add_ranging_attr(nan, peer, buf);
	nan_add_ranging_setup_attr(nan, peer, buf);

	if (subtype == NAN_SUBTYPE_RANGING_REQUEST) {
		struct nan_schedule *sched = &nan->sched;
		int req_freq = peer->ranging_setup.params.freq;
		struct nan_chan_schedule *chan_sched = NULL;
		struct nan_chan_schedule dummy_chan_sched;
		int i;

		for (i = 0; i < sched->n_chans; i++) {
			if (sched->chans[i].chan.freq == req_freq) {
				chan_sched = &sched->chans[i];
				break;
			}
		}

		if (chan_sched) {
			wpa_printf(MSG_DEBUG, "NAN: Propose local availability for requested freq %d",
				req_freq);
			nan_add_avail_attrs(nan, sched->sequence_id,
							sched->map_ids_bitmap,
							NAN_AVAIL_ENTRY_CTRL_TYPE_COND,
							1, chan_sched, buf, true);
		} else {
			wpa_printf(MSG_DEBUG, "NAN: Requested freq %d not in local schedule during build,"
				" using dummy always-awake availability", req_freq);
			os_memset(&dummy_chan_sched, 0, sizeof(dummy_chan_sched));
			dummy_chan_sched.chan.freq = req_freq;
			dummy_chan_sched.chan.center_freq1 = req_freq;
			dummy_chan_sched.chan.bandwidth = 20;
			dummy_chan_sched.map_id = 1;

			dummy_chan_sched.committed.duration = 0;
			dummy_chan_sched.committed.period = 1;
			dummy_chan_sched.committed.offset = 0;
			dummy_chan_sched.committed.len = 1;
			dummy_chan_sched.committed.bitmap[0] = 0xFF;

			nan_add_avail_attrs(nan, 1, // sequence_id
						2, // map_ids_bitmap (bit 1 set, map_id=1)
						NAN_AVAIL_ENTRY_CTRL_TYPE_COND,
						1, &dummy_chan_sched, buf, true);
		}
	} else if (subtype == NAN_SUBTYPE_RANGING_RESPONSE) {
		if (peer->ranging_setup.has_committed_sched) {
			struct nan_schedule *sched = &peer->ranging_setup.committed_sched;
			wpa_printf(MSG_DEBUG, "NAN: Ranging Response: Add committed CRS");
			nan_add_avail_attrs(nan, sched->sequence_id,
						sched->map_ids_bitmap,
						NAN_AVAIL_ENTRY_CTRL_TYPE_COMMITTED,
						sched->n_chans, sched->chans, buf, true);
		}
	}
	return 0;
}


static bool is_freq_in_channels(const struct nan_channels *chans, int freq)
{
	unsigned int i;
	for (i = 0; i < chans->n_chans; i++) {
		int f = ieee80211_chan_to_freq(NULL, chans->chans[i].op_class, chans->chans[i].channel);
		if (f == freq)
			return true;
	}
	return false;
}


int nan_ranging_negotiate_committed_range_schedule(struct nan_data *nan,
				struct nan_peer *peer,
				struct dl_list *peer_avail,
				struct nan_ranging_params *params)
{
	struct nan_schedule *local_sched = &nan->sched;
	struct nan_schedule *crs;
	struct nan_avail_entry *peer_entry;
	struct nan_chan_schedule *chosen_local_chan = NULL;
	struct nan_avail_entry *chosen_peer_entry = NULL;
	struct nan_time_bitmap intersected_tbm;
	struct nan_chan_schedule dummy_local_chan;
	int i, k;
	u8 local_op_class;
	u16 local_chan_bm, local_pri_chan_bm;
	bool found = false;

	wpa_printf(MSG_DEBUG, "NAN: Negotiating CRS with peer " MACSTR, MAC2STR(peer->nmi_addr));

	if (local_sched->n_chans > 0) {
		/* First pass: prefer 5 GHz (Op Class 128) if 5 GHz band is supported */
		if (nan->cfg->dev_capa.supported_bands & NAN_DEV_CAPA_SBAND_5G) {
			for (i = 0; i < local_sched->n_chans; i++) {
				struct nan_chan_schedule *local_chan = &local_sched->chans[i];
				if (nan_get_chan_bm(nan, &local_chan->chan, &local_op_class,
						&local_chan_bm, &local_pri_chan_bm) != 0)
					continue;

				if (local_op_class != 128)
					continue;

				dl_list_for_each(peer_entry, peer_avail, struct nan_avail_entry, list) {
					if (peer_entry->band_chan_type != NAN_TYPE_CHANNEL)
						continue;

					for (k = 0; k < peer_entry->n_band_chan; k++) {
						struct nan_chan_entry *peer_chan = &peer_entry->band_chan[k].u.chan;
						if (peer_chan->op_class == local_op_class &&
						    (le_to_host16(peer_chan->chan_bitmap) & local_chan_bm)) {
							if (nan_intersect_time_bitmap(&peer_entry->tbm,
									&local_chan->committed, &intersected_tbm) ||
							    nan_intersect_time_bitmap(&peer_entry->tbm,
									&local_chan->conditional, &intersected_tbm)) {
								chosen_local_chan = local_chan;
								chosen_peer_entry = peer_entry;
								found = true;
								break;
							}
						}
					}
					if (found)
						break;
				}
				if (found)
					break;
			}
		}

		/* Second pass: fallback to 2.4 GHz (Op Class 81) */
		if (!found) {
			for (i = 0; i < local_sched->n_chans; i++) {
				struct nan_chan_schedule *local_chan = &local_sched->chans[i];
				if (nan_get_chan_bm(nan, &local_chan->chan, &local_op_class,
						&local_chan_bm, &local_pri_chan_bm) != 0)
					continue;

				if (local_op_class != 81)
					continue;

				dl_list_for_each(peer_entry, peer_avail, struct nan_avail_entry, list) {
					if (peer_entry->band_chan_type != NAN_TYPE_CHANNEL)
						continue;

					for (k = 0; k < peer_entry->n_band_chan; k++) {
						struct nan_chan_entry *peer_chan = &peer_entry->band_chan[k].u.chan;
						if (peer_chan->op_class == local_op_class &&
						    (le_to_host16(peer_chan->chan_bitmap) & local_chan_bm)) {
							if (nan_intersect_time_bitmap(&peer_entry->tbm,
									&local_chan->committed, &intersected_tbm) ||
							    nan_intersect_time_bitmap(&peer_entry->tbm,
									&local_chan->conditional, &intersected_tbm)) {
								chosen_local_chan = local_chan;
								chosen_peer_entry = peer_entry;
								found = true;
								break;
							}
						}
					}
					if (found)
						break;
				}
				if (found)
					break;
			}
		}
	} else {
		/* Fallback when local schedule is empty
		 * intersect peer's availability with allowed channels
		 */
		struct nan_channels chans;
		bool chans_loaded = false;

		os_memset(&chans, 0, sizeof(chans));
		if (nan->cfg->get_chans &&
		    nan->cfg->get_chans(nan->cfg->cb_ctx, 1, &chans) == 0) {
			chans_loaded = true;
		}

		if (chans_loaded) {
			wpa_printf(MSG_DEBUG, "NAN: CRS fallback: allowed channels count=%u", chans.n_chans);
			for (i = 0; i < chans.n_chans; i++) {
				wpa_printf(MSG_DEBUG, "NAN: allowed[%d]: op_class=%u channel=%u",
					   i, chans.chans[i].op_class, chans.chans[i].channel);
			}

			/* First pass: prefer 5 GHz (Op Class 128) if 5 GHz band is supported */
			if (nan->cfg->dev_capa.supported_bands & NAN_DEV_CAPA_SBAND_5G) {
				dl_list_for_each(peer_entry, peer_avail, struct nan_avail_entry, list) {
					wpa_printf(MSG_DEBUG, "NAN: peer_entry: band_chan_type=%u, n_band_chan=%u",
						   peer_entry->band_chan_type, peer_entry->n_band_chan);
					if (peer_entry->band_chan_type != NAN_TYPE_CHANNEL)
						continue;

					for (k = 0; k < peer_entry->n_band_chan; k++) {
						struct nan_chan_entry *peer_chan = &peer_entry->band_chan[k].u.chan;
						const struct oper_class_map *op;
						u16 chan_bitmap;
						int bit_idx;

						wpa_printf(MSG_DEBUG, "NAN: peer_chan[%d]: op_class=%u chan_bitmap=0x%x",
							   k, peer_chan->op_class, le_to_host16(peer_chan->chan_bitmap));
						if (peer_chan->op_class != 128)
							continue;

						op = get_oper_class(NULL, peer_chan->op_class);
						if (!op)
							continue;
						chan_bitmap = le_to_host16(peer_chan->chan_bitmap);
						for (bit_idx = 0; bit_idx < 16; bit_idx++) {
							if (!(chan_bitmap & (1 << bit_idx)))
								continue;
							u8 chan_id = op_class_idx_to_chan(op, bit_idx);
							if (!chan_id)
								continue;
							int freq = ieee80211_chan_to_freq(NULL, peer_chan->op_class, chan_id);
							if (freq < 0)
								continue;

							wpa_printf(MSG_DEBUG, "NAN: Check freq %d", freq);
							if (is_freq_in_channels(&chans, freq)) {
								wpa_printf(MSG_DEBUG, "NAN: Matched allowed freq %d", freq);
								if (peer_entry->tbm.len == 0) {
									wpa_printf(MSG_DEBUG,
										"NAN: Peer TBM is empty, using default always-awake");
									os_memset(&intersected_tbm, 0, sizeof(intersected_tbm));
									intersected_tbm.len = 1;
									intersected_tbm.bitmap[0] = 0xFF;
									intersected_tbm.period = 1;
								} else {
									intersected_tbm = peer_entry->tbm;
								}
								os_memset(&dummy_local_chan, 0, sizeof(dummy_local_chan));
								dummy_local_chan.chan.freq = freq;
								dummy_local_chan.chan.center_freq1 = freq;
								int bw = op_class_to_bandwidth(peer_chan->op_class);
								dummy_local_chan.chan.bandwidth = bw;
								dummy_local_chan.chan.center_freq1 = freq;
								if (bw == 80) {
									int pri_idx = ffs(peer_chan->pri_chan_bitmap) - 1;
									if (pri_idx >= 0 && pri_idx < 4) {
										dummy_local_chan.chan.freq = freq - 30 + (pri_idx * 20);
									} else {
										dummy_local_chan.chan.freq = freq - 30; // Fallback
									}
								} else if (bw == 160) {
									int pri_idx = ffs(peer_chan->pri_chan_bitmap) - 1;
									if (pri_idx >= 0 && pri_idx < 8) {
										dummy_local_chan.chan.freq = freq - 70 + (pri_idx * 20);
									} else {
										dummy_local_chan.chan.freq = freq - 70; // Fallback
									}
								}
								chosen_local_chan = &dummy_local_chan;
								chosen_peer_entry = peer_entry;
								found = true;
								break;
							}
						}
						if (found)
							break;
					}
					if (found)
						break;
				}
			}

			/* Second pass: fallback to 2.4 GHz (Op Class 81) */
			if (!found) {
				dl_list_for_each(peer_entry, peer_avail, struct nan_avail_entry, list) {
					wpa_printf(MSG_DEBUG,
						"NAN: 2nd pass: peer_entry: band_chan_type=%u, n_band_chan=%u",
						peer_entry->band_chan_type, peer_entry->n_band_chan);
					if (peer_entry->band_chan_type != NAN_TYPE_CHANNEL)
						continue;

					for (k = 0; k < peer_entry->n_band_chan; k++) {
						struct nan_chan_entry *peer_chan = &peer_entry->band_chan[k].u.chan;
						const struct oper_class_map *op;
						u16 chan_bitmap;
						int bit_idx;

						wpa_printf(MSG_DEBUG,
							"NAN: 2nd pass: peer_chan[%d]: op_class=%u chan_bitmap=0x%x",
							k, peer_chan->op_class, le_to_host16(peer_chan->chan_bitmap));
						if (peer_chan->op_class != 81)
							continue;

						op = get_oper_class(NULL, peer_chan->op_class);
						if (!op)
							continue;
						chan_bitmap = le_to_host16(peer_chan->chan_bitmap);
						for (bit_idx = 0; bit_idx < 16; bit_idx++) {
							if (!(chan_bitmap & (1 << bit_idx)))
								continue;
							u8 chan_id = op_class_idx_to_chan(op, bit_idx);
							if (!chan_id)
								continue;
							int freq = ieee80211_chan_to_freq(NULL, peer_chan->op_class, chan_id);
							if (freq < 0)
								continue;

							wpa_printf(MSG_DEBUG, "NAN: Check freq %d", freq);
							if (is_freq_in_channels(&chans, freq)) {
								wpa_printf(MSG_DEBUG, "NAN: Matched allowed freq %d", freq);
								if (peer_entry->tbm.len == 0) {
									wpa_printf(MSG_DEBUG,
										"NAN: Peer TBM is empty, using default always-awake");
									os_memset(&intersected_tbm, 0, sizeof(intersected_tbm));
									intersected_tbm.len = 1;
									intersected_tbm.bitmap[0] = 0xFF;
									intersected_tbm.period = 1;
								} else {
									intersected_tbm = peer_entry->tbm;
								}
								os_memset(&dummy_local_chan, 0, sizeof(dummy_local_chan));
								dummy_local_chan.chan.freq = freq;
								dummy_local_chan.chan.center_freq1 = freq;
								dummy_local_chan.chan.bandwidth = 20; // Default
								chosen_local_chan = &dummy_local_chan;
								chosen_peer_entry = peer_entry;
								found = true;
								break;
							}
						}
						if (found)
							break;
					}
					if (found)
						break;
				}
			}
			os_free(chans.chans);
		} else {
			wpa_printf(MSG_DEBUG, "NAN: CRS fallback: failed to load allowed channels");
		}
	}

	if (!found) {
		wpa_printf(MSG_DEBUG, "NAN: No common ranging schedule found");
		return -1;
	}

	/* Populate committed_sched */
	crs = &peer->ranging_setup.committed_sched;
	os_memset(crs, 0, sizeof(*crs));
	crs->sequence_id = local_sched->sequence_id;
	crs->n_chans = 1;
	crs->chans[0].chan = chosen_local_chan->chan;
	crs->chans[0].committed = intersected_tbm;
	if (local_sched->n_chans > 0) {
		crs->chans[0].map_id = chosen_local_chan->map_id;
		crs->map_ids_bitmap = BIT(chosen_local_chan->map_id);
	} else {
		crs->chans[0].map_id = chosen_peer_entry->map_id;
		crs->map_ids_bitmap = BIT(chosen_peer_entry->map_id);
	}
	peer->ranging_setup.has_committed_sched = true;

	/* Update params */
	params->freq = chosen_local_chan->chan.freq;
	params->bw = chosen_local_chan->chan.bandwidth;
	if (nan_get_chan_info(nan, &chosen_local_chan->chan,
			      &params->op_class, &params->channel) != 0) {
		wpa_printf(MSG_ERROR,
			   "NAN: Failed to get channel info for negotiated freq %d",
			   params->freq);
		return -1;
	}

	wpa_printf(MSG_DEBUG, "NAN: Negotiated CRS: freq=%d, channel=%d, op_class=%d",
		   params->freq, params->channel, params->op_class);
	return 0;
}


int nan_action_rx_ranging(struct nan_data *nan, struct nan_peer *peer,
				struct nan_msg *msg)
{
	struct nan_attrs *attrs = &msg->attrs;
	struct nan_ranging_params negotiated_params;
	struct nan_peer_info peer_info;
	const struct dl_list *peer_avail = NULL;
	u8 status = 0; /* 0: Accept */
	u8 reason = 0;

	wpa_printf(MSG_DEBUG, "NAN: Rx Ranging NAF subtype %u", msg->oui_subtype);

	os_memset(&negotiated_params, 0, sizeof(negotiated_params));
	if (msg->oui_subtype == NAN_SUBTYPE_RANGING_REQUEST) {
		struct nan_attr_ranging_setup *setup;
		u8 type;

		if (!attrs->ranging_setup) {
			wpa_printf(MSG_DEBUG, "NAN: Ranging Request missing Setup attribute");
			return -1;
		}

		setup = (struct nan_attr_ranging_setup *)attrs->ranging_setup;

		if (peer->ranging_setup.state != NAN_RANGING_STATE_IDLE) {
			if (peer->ranging_setup.state == NAN_RANGING_STATE_RESP_SENT &&
			    setup->dialog_token == peer->ranging_setup.dialog_token) {
				wpa_printf(MSG_DEBUG, "NAN: Rx duplicate Ranging Request from " MACSTR
							", re-sending response", MAC2STR(peer->nmi_addr));
				eloop_cancel_timeout(nan_ranging_state_timeout, nan, peer);
				eloop_register_timeout(NAN_RANGING_SETUP_TIMEOUT, 0,
						       nan_ranging_state_timeout, nan, peer);
				nan_action_send(nan, peer, NAN_SUBTYPE_RANGING_RESPONSE);
				return 0;
			}
			wpa_printf(MSG_DEBUG, "NAN: Rx Ranging Request from " MACSTR
						" while in state %d, ignoring", MAC2STR(peer->nmi_addr),
						peer->ranging_setup.state);
			return -1;
		}

		type = setup->type_and_status & NAN_RANGING_SETUP_TYPE_MASK;
		if (type != NAN_RANGING_SETUP_TYPE_REQUEST) {
			wpa_printf(MSG_DEBUG, "NAN: Invalid setup type %u in Ranging Request", type);
			return -1;
		}

		wpa_printf(MSG_DEBUG, "NAN: Ranging Request received, dialog token %u",
			setup->dialog_token);

		if (!nan->cfg->ranging_negotiated) {
			wpa_printf(MSG_DEBUG, "NAN: Ranging not supported (no callback)");
			status = 1; /* Reject */
			reason = NAN_REASON_UNSPECIFIED_REASON;
		}

		/* Parse FTM parameters if present */
		if (setup->ranging_control & NAN_RANGING_SETUP_CTRL_FTM_PARAMS_PRESENT) {
			if (attrs->ranging_setup_len < sizeof(*setup) + 3) {
				wpa_printf(MSG_DEBUG, "NAN: Ranging Setup attr too short for FTM params");
				status = 1;
				reason = NAN_REASON_INVALID_PARAMETERS;
			} else {
				u8 *ftm_ptr = (u8 *)(setup + 1);
				u32 ftm_val = ftm_ptr[0] | (ftm_ptr[1] << 8) | (ftm_ptr[2] << 16);

				u8 max_burst_duration =
					(ftm_val >> NAN_FTM_PARAM_DURATION_SHIFT) & NAN_FTM_PARAM_DURATION_MASK;
				u8 min_delta_ftm =
					(ftm_val >> NAN_FTM_PARAM_DELTA_SHIFT) & NAN_FTM_PARAM_DELTA_MASK;
				u8 max_ftms_per_burst =
					(ftm_val >> NAN_FTM_PARAM_FTMS_SHIFT) & NAN_FTM_PARAM_FTMS_MASK;
				u8 ftm_format_bw =
					(ftm_val >> NAN_FTM_PARAM_FORMAT_SHIFT) & NAN_FTM_PARAM_FORMAT_MASK;

				wpa_printf(MSG_DEBUG,
					"NAN: Rx FTM Params: duration=%u, delta=%u, ftms=%u, format=%u",
					max_burst_duration, min_delta_ftm, max_ftms_per_burst, ftm_format_bw);

				negotiated_params.burst_size = max_ftms_per_burst;
				negotiated_params.burst_duration = max_burst_duration;
				negotiated_params.min_delta_ftm = min_delta_ftm;
			}
		} else {
			negotiated_params.burst_size = 0;
		}

		/* Parse Peer's Availability and negotiate CRS */
		os_memset(&peer_info, 0, sizeof(peer_info));
		dl_list_init(&peer_info.avail_entries);

		peer->ranging_setup.has_committed_sched = false;

		if (status == 0) {
			if (nan_avail_info(nan, peer, attrs, &peer_info, 0) == 0) {
				wpa_printf(MSG_DEBUG, "NAN: Debug CRS: peer_info empty=%d, peer->info empty=%d",
					dl_list_empty(&peer_info.avail_entries),
					dl_list_empty(&peer->info.avail_entries));
				if (!dl_list_empty(&peer_info.avail_entries)) {
					peer_avail = &peer_info.avail_entries;
				} else {
					peer_avail = &peer->info.avail_entries;
				}
				wpa_printf(MSG_DEBUG,
					"NAN: Debug CRS: using peer_avail=%p (info=%p, peer->info=%p), empty=%d",
					peer_avail, &peer_info.avail_entries, &peer->info.avail_entries,
					dl_list_empty(peer_avail));
				if (nan_ranging_negotiate_committed_range_schedule(nan,
						peer, &peer_info.avail_entries, &negotiated_params) != 0) {
					wpa_printf(MSG_DEBUG, "NAN: CRS negotiation failed, rejecting ranging");
					status = 1; /* Reject */
					reason = NAN_REASON_RANGING_SCHED_NOT_ACCEPT;
				}
			} else {
				wpa_printf(MSG_DEBUG, "NAN: Failed to parse peer availability, rejecting ranging");
				status = 1;
				reason = NAN_REASON_INVALID_PARAMETERS;
			}
		}
		nan_peer_flush_avail(&peer_info);

		/* Set state to RESP_SENT and populate parameters */
		peer->ranging_setup.state = NAN_RANGING_STATE_RESP_SENT;
		peer->ranging_setup.dialog_token = setup->dialog_token;
		peer->ranging_setup.status = status;
		peer->ranging_setup.reason = reason;
		peer->ranging_setup.params = negotiated_params;

		/* Send the response (will include the CRS Availability Attribute
		 * if has_committed_sched is true)
		 */
		nan_action_send(nan, peer, NAN_SUBTYPE_RANGING_RESPONSE);

		if (status == 0) {
			eloop_register_timeout(NAN_RANGING_SETUP_TIMEOUT, 0,
					       nan_ranging_state_timeout, nan, peer);
			if (nan->cfg->ranging_negotiated) {
				nan->cfg->ranging_negotiated(nan->cfg->cb_ctx, peer->nmi_addr,
							     false /* is_initiator */,
							     &peer->ranging_setup.params);
			}
		} else {
			peer->ranging_setup.state = NAN_RANGING_STATE_IDLE;
		}

	} else if (msg->oui_subtype == NAN_SUBTYPE_RANGING_RESPONSE) {
		struct nan_attr_ranging_setup *setup;
		u8 type;
		u8 resp_status;

		if (!attrs->ranging_setup) {
			wpa_printf(MSG_DEBUG, "NAN: Ranging Response missing Setup attribute");
			return -1;
		}

		setup = (struct nan_attr_ranging_setup *)attrs->ranging_setup;

		if (peer->ranging_setup.state != NAN_RANGING_STATE_REQ_SENT) {
			wpa_printf(MSG_DEBUG, "NAN: Unsolicited Ranging Response from " MACSTR
					" (state=%d), ignoring", MAC2STR(peer->nmi_addr),
					peer->ranging_setup.state);
			return -1;
		}

		if (setup->dialog_token != peer->ranging_setup.dialog_token) {
			wpa_printf(MSG_DEBUG,
				"NAN: Ranging Response token mismatch (rx %u, expected %u), ignoring",
				setup->dialog_token, peer->ranging_setup.dialog_token);
			return -1;
		}

		eloop_cancel_timeout(nan_ranging_state_timeout, nan, peer);

		type = setup->type_and_status & NAN_RANGING_SETUP_TYPE_MASK;
		if (type != NAN_RANGING_SETUP_TYPE_RESPONSE) {
			wpa_printf(MSG_DEBUG, "NAN: Invalid setup type %u in Ranging Response", type);
			return -1;
		}

		resp_status =
			(setup->type_and_status & NAN_RANGING_SETUP_STATUS_MASK) >>
			NAN_RANGING_SETUP_STATUS_SHIFT;
		wpa_printf(MSG_DEBUG,
			"NAN: Ranging Response received, dialog token %u, status %u, reason %u",
			setup->dialog_token, resp_status, setup->reason_code);

		if (resp_status == 0) { /* Accepted */
			if (setup->ranging_control & NAN_RANGING_SETUP_CTRL_FTM_PARAMS_PRESENT) {
				if (attrs->ranging_setup_len < sizeof(*setup) + 3) {
					wpa_printf(MSG_DEBUG, "NAN: Ranging Setup attr too short for FTM params");
					return -1;
				}
				u8 *ftm_ptr = (u8 *)(setup + 1);
				u32 ftm_val = ftm_ptr[0] | (ftm_ptr[1] << 8) | (ftm_ptr[2] << 16);

				negotiated_params.burst_duration =
					(ftm_val >> NAN_FTM_PARAM_DURATION_SHIFT) & NAN_FTM_PARAM_DURATION_MASK;
				negotiated_params.min_delta_ftm =
					(ftm_val >> NAN_FTM_PARAM_DELTA_SHIFT) & NAN_FTM_PARAM_DELTA_MASK;
				negotiated_params.burst_size =
					(ftm_val >> NAN_FTM_PARAM_FTMS_SHIFT) & NAN_FTM_PARAM_FTMS_MASK;
			} else {
				negotiated_params.burst_size = 0;
			}

			/* Parse CRS from response to get negotiated channel */
			os_memset(&peer_info, 0, sizeof(peer_info));
			dl_list_init(&peer_info.avail_entries);

			negotiated_params.freq = 0;

			if (nan_avail_info(nan, peer, attrs, &peer_info, 0) == 0) {
				struct nan_avail_entry *entry;
				const struct oper_class_map *op;
				struct nan_chan_entry *peer_chan;
				u16 chan_bitmap;
				int idx;
				u8 chan_id;
				int freq;

				dl_list_for_each(entry, &peer_info.avail_entries, struct nan_avail_entry, list) {
					if (entry->type == NAN_AVAIL_ENTRY_CTRL_TYPE_COMMITTED &&
					    entry->band_chan_type == NAN_TYPE_CHANNEL &&
					    entry->n_band_chan > 0) {
						peer_chan = &entry->band_chan[0].u.chan;
						/*
						 * Parse the channel bitmap of peer channel and find the first
						 * set to obtain the frequency of the committed ranging schedule (CRS)
						 */
						op = get_oper_class(NULL, peer_chan->op_class);
						if (op) {
							chan_bitmap = le_to_host16(peer_chan->chan_bitmap);
							idx = ffs(chan_bitmap) - 1;
							if (idx >= 0) {
								chan_id = op_class_idx_to_chan(op, idx);
								if (chan_id) {
									freq = ieee80211_chan_to_freq(NULL,
												peer_chan->op_class,
												chan_id);
									if (freq > 0) {
										negotiated_params.freq = freq;
										negotiated_params.channel = chan_id;
										negotiated_params.op_class = peer_chan->op_class;
										negotiated_params.bw =
											op_class_to_bandwidth(peer_chan->op_class);
										if (negotiated_params.bw == 80) {
											int pri_idx = ffs(peer_chan->pri_chan_bitmap) - 1;
											if (pri_idx >= 0 && pri_idx < 4) {
												negotiated_params.freq = freq - 30 + (pri_idx * 20);
												u8 primary_chan;
												if (ieee80211_freq_to_chan(negotiated_params.freq,
														&primary_chan) != NUM_HOSTAPD_MODES) {
													negotiated_params.channel = primary_chan;
												}
											}
										} else if (negotiated_params.bw == 160) {
											int pri_idx = ffs(peer_chan->pri_chan_bitmap) - 1;
											if (pri_idx >= 0 && pri_idx < 8) {
												negotiated_params.freq = freq - 70 + (pri_idx * 20);
												u8 primary_chan;
												if (ieee80211_freq_to_chan(negotiated_params.freq,
														&primary_chan) != NUM_HOSTAPD_MODES) {
													negotiated_params.channel = primary_chan;
												}
											}
										}
									}
								}
							}
						}
						wpa_printf(MSG_DEBUG,
							   "NAN: CRS parsed: freq=%d, channel=%d, op_class=%d",
							   negotiated_params.freq,
							   negotiated_params.channel,
							   negotiated_params.op_class);
						break;
					}
				}
			} else {
				wpa_printf(MSG_DEBUG, "NAN: Failed to parse CRS");
			}
			nan_peer_flush_avail(&peer_info);

			if (negotiated_params.freq == 0) {
				wpa_printf(MSG_ERROR,
					   "NAN: Failed to negotiate common ranging channel");
				peer->ranging_setup.state = NAN_RANGING_STATE_IDLE;
				if (nan->cfg->ranging_negotiated) {
					nan->cfg->ranging_negotiated(nan->cfg->cb_ctx, peer->nmi_addr,
								     true /* is_initiator */,
								     NULL);
				}
				return -1;
			}

			peer->ranging_setup.state = NAN_RANGING_STATE_RESP_RECV;
			peer->ranging_setup.dialog_token = setup->dialog_token;
			peer->ranging_setup.status = resp_status;
			peer->ranging_setup.reason = setup->reason_code;
			peer->ranging_setup.params = negotiated_params;

			if (nan->cfg->ranging_negotiated) {
				nan->cfg->ranging_negotiated(nan->cfg->cb_ctx, peer->nmi_addr,
							     true /* is_initiator */,
							     &peer->ranging_setup.params);
			}
		} else {
			wpa_printf(MSG_DEBUG, "NAN: Ranging request rejected by peer");
			peer->ranging_setup.state = NAN_RANGING_STATE_IDLE;
			if (nan->cfg->ranging_negotiated) {
				nan->cfg->ranging_negotiated(nan->cfg->cb_ctx, peer->nmi_addr,
							     true /* is_initiator */,
							     NULL);
			}
		}
	}

	return 0;
}


int nan_range_request(struct nan_data *nan, const u8 *peer_addr,
				struct nan_ranging_params *params)
{
	struct nan_peer *peer;
	struct nan_schedule *sched = &nan->sched;
	struct nan_sched_chan dummy_chan;
	size_t sched_idx = 0;
	int i;
	bool freq_found = false;

	wpa_printf(MSG_DEBUG, "NAN: Range request to " MACSTR " requested freq=%d",
		   MAC2STR(peer_addr), params->freq);

	if (params->freq == 0) {
		if (sched->n_chans > 0) {
			if (!(nan->cfg->dev_capa.supported_bands &
			      NAN_DEV_CAPA_SBAND_5G)) {
				for (i = 0; i < sched->n_chans; i++) {
					if (sched->chans[i].chan.freq < 3000) {
						sched_idx = i;
						break;
					}
				}
			}
			params->freq = sched->chans[sched_idx].chan.freq;
			params->bw = sched->chans[sched_idx].chan.bandwidth;
			if (nan_get_chan_info(nan,
					      &sched->chans[sched_idx].chan,
					      &params->op_class,
					      &params->channel) != 0) {
				wpa_printf(MSG_DEBUG,
					   "NAN: Failed to get channel info for default freq %d",
					   params->freq);
				return -1;
			}
			freq_found = true;
		} else {
			wpa_printf(MSG_DEBUG,
				   "NAN: Local schedule is empty, fall back to default 2437 MHz");
			os_memset(&dummy_chan, 0, sizeof(dummy_chan));
			dummy_chan.freq = 2437;
			dummy_chan.center_freq1 = 2437;
			dummy_chan.bandwidth = 20;
			params->freq = 2437;
			params->bw = 20;
			if (nan_get_chan_info(nan, &dummy_chan,
					      &params->op_class,
					      &params->channel) != 0) {
				wpa_printf(MSG_DEBUG,
					   "NAN: Failed to get channel info for fallback freq 2437");
				return -1;
			}
			freq_found = true;
		}
	} else {
		/* Check if the requested frequency is in our local schedule */
		for (i = 0; i < sched->n_chans; i++) {
			if (sched->chans[i].chan.freq == params->freq) {
				if (params->bw == 0)
					params->bw = sched->chans[i].chan.bandwidth;
				if (params->channel == 0 || params->op_class == 0) {
					if (nan_get_chan_info(nan,
							      &sched->chans[i].chan,
							      &params->op_class,
							      &params->channel) != 0) {
						wpa_printf(MSG_DEBUG,
							   "NAN: Failed to get channel info for freq %d",
							   params->freq);
						return -1;
					}
				}
				freq_found = true;
				if (!params->channel || !params->op_class || !params->bw) {
					if (params->freq == 5745) {
						params->channel = 149;
						params->op_class = 128;
						params->bw = 80;
					} else if (params->freq == 2437) {
						params->channel = 6;
						params->op_class = 81;
						params->bw = 20;
					} else {
						/* Fallback defaults based on frequency */
						if (params->freq >= 5170) {
							params->channel = 149;
							params->op_class = 128;
							params->bw = sched->chans[i].chan.bandwidth ?
								sched->chans[i].chan.bandwidth : 80;
						} else {
							params->channel = 6;
							params->op_class = 81;
							params->bw = sched->chans[i].chan.bandwidth ?
								sched->chans[i].chan.bandwidth : 20;
						}
					}
				}
				break;
			}
		}
		if (!freq_found && sched->n_chans == 0) {
			struct nan_sched_chan dummy_chan;
			wpa_printf(MSG_DEBUG,
				"NAN: Requested freq %d not in local schedule (empty), allowing fallback",
				params->freq);
			os_memset(&dummy_chan, 0, sizeof(dummy_chan));
			dummy_chan.freq = params->freq;
			dummy_chan.center_freq1 = params->freq;
			if (params->bw == 0)
				params->bw = 20;
			dummy_chan.bandwidth = params->bw;
			if (params->channel == 0 || params->op_class == 0) {
				if (nan_get_chan_info(nan, &dummy_chan,
						&params->op_class, &params->channel) != 0) {
					wpa_printf(MSG_DEBUG,
						"NAN: Failed to get channel info for freq %d", params->freq);
					return -1;
				}
			}
			freq_found = true;
		}
	}

	if (!freq_found) {
		wpa_printf(MSG_DEBUG, "NAN: Requested freq %d not in local schedule",
			   params->freq);
		return -1;
	}

	peer = nan_get_peer(nan, peer_addr);
	if (!peer) {
		wpa_printf(MSG_DEBUG, "NAN: Peer " MACSTR " not found for ranging",
			   MAC2STR(peer_addr));
		return -1;
	}

	peer->ranging_setup.state = NAN_RANGING_STATE_REQ_SENT;
	peer->ranging_setup.dialog_token = ++nan->next_dialog_token;
	peer->ranging_setup.params = *params;

	if (nan_action_send(nan, peer, NAN_SUBTYPE_RANGING_REQUEST)) {
		wpa_printf(MSG_DEBUG, "NAN: Failed to send Ranging Request NAF");
		peer->ranging_setup.state = NAN_RANGING_STATE_IDLE;
		return -1;
	}

	eloop_register_timeout(NAN_RANGING_SETUP_TIMEOUT, 0,
			       nan_ranging_state_timeout, nan, peer);

	return 0;
}


void nan_ranging_state_timeout(void *eloop_ctx, void *timeout_ctx)
{
	struct nan_data *nan = eloop_ctx;
	struct nan_peer *peer = timeout_ctx;
	bool is_initiator;

	wpa_printf(MSG_DEBUG, "NAN: Ranging timeout expired: " MACSTR,
		   MAC2STR(peer->nmi_addr));

	if (peer->ranging_setup.state != NAN_RANGING_STATE_REQ_SENT &&
	    peer->ranging_setup.state != NAN_RANGING_STATE_RESP_SENT)
		return;

	is_initiator = peer->ranging_setup.state == NAN_RANGING_STATE_REQ_SENT;

	wpa_printf(MSG_DEBUG, "NAN: Resetting ranging state from %d to IDLE on timeout",
		   peer->ranging_setup.state);
	peer->ranging_setup.state = NAN_RANGING_STATE_IDLE;

	if (nan->cfg->ranging_negotiated) {
		nan->cfg->ranging_negotiated(nan->cfg->cb_ctx, peer->nmi_addr,
					     is_initiator, NULL);
	}
}


void nan_ranging_complete(struct nan_data *nan, struct nan_peer *peer)
{
	wpa_printf(MSG_DEBUG, "NAN: Ranging complete for " MACSTR ", cancel timeout",
		   MAC2STR(peer->nmi_addr));
	eloop_cancel_timeout(nan_ranging_state_timeout, nan, peer);
	peer->ranging_setup.state = NAN_RANGING_STATE_IDLE;
}
