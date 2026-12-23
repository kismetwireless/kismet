#!/bin/bash
# Replay the mtwifi test pcaps through a Kismet build and check the alerts each raises:
# NOCLIENTMFP and the client capabilities taken from (re)association requests, the SAEnguine
# single-frame alerts (UNPROTROBUSTACTION among them), and the SAEnguine association request
# alerts (WPSASSOCBYPASS, OWEASSOCCRASH, SAEASSOCNOMFP) and authentication alert (CLIENTREMOVAL),
# and the data and spectrum management alerts (FOURADDREAPOL, UNPROTDATARSN, RADARREPORT), and the
# PiSKuit several-AKM alert (MULTIAKMASSOC) on association requests and message 2, and the
# PiSKuit OWE public key alert (OWEDHBADPOINT), and the PiSKuit login and removal alerts
# (SAEOPENLOGIN, ASSOCSSIDMISMATCH).
# Each scenario runs in its own Kismet instance; every JSON
# reply is parsed as strict UTF-8, and a scenario whose check fails or crashes fails.
#
# Usage: test/dot11_mtwifi/run.sh [kismet build dir] [scenario...]
# Needs python3, curl and ss; uses port $MTWIFI_TEST_PORT (2675 by default) on 127.0.0.1, and
# no remote capture port or log files, so it can run next to a Kismet server.  GLOBAL_LOCK=1
# runs with dot11.global_device_lock=true.  Work files go under $TMPDIR; set KEEP=1 to keep them.

HERE=$(cd "$(dirname "$0")" && pwd)
K=$(cd "${1:-$HERE/../..}" && pwd) || exit 1
shift
PORT=${MTWIFI_TEST_PORT:-2675}

port_busy() {
    ss -ltn 2>/dev/null | grep -q "[:.]$PORT " || curl -s -o /dev/null "http://127.0.0.1:$PORT/"
}

if port_busy; then
    echo "port $PORT is already in use; set MTWIFI_TEST_PORT to a free port"
    exit 1
fi

WORK=$(mktemp -d "${TMPDIR:-/tmp}/mtwifi-test.XXXXXX") || exit 1
if [ -n "$KEEP" ]; then echo "work dir: $WORK"; else trap 'rm -rf "$WORK"' EXIT; fi

AP=02:00:5E:10:00:01
CLIENT=02:00:5E:10:00:10
# The client PoC 08's 4-address frame names as its source
VICTIM=02:00:5E:10:00:11
# A multi-link station's MLD address, and a wired 802.1X supplicant behind a bridge
STA_MLD=02:00:5E:10:00:23
WIRED_PC=02:00:5E:10:00:25

# Expected alerts per scenario as HEADER=count or HEADER=count/severity, where count may be a
# range lo-hi; every checked header not listed must stay at 0.  tx=N checks the client's
# max_tx_power.
expect() {
    case "$1" in
        assoc_mfpc_bss)     echo "NOCLIENTMFP=1 tx=20" ;;  # client without MFP, BSS MFP capable
        reassoc_mfpc_bss)   echo "NOCLIENTMFP=1 tx=20" ;;  # the same as a reassociation request
        assoc_mfpr_bss)     echo "NOCLIENTMFP=1 tx=20" ;;  # BSS requires MFP
        hidden_probe_resp)  echo "NOCLIENTMFP=1 tx=20" ;;  # hidden BSS; its probe response for the name has MFPC
        hidden_beacon)      echo "NOCLIENTMFP=1 tx=20" ;;  # hidden BSS; only its beacons have MFPC
        assoc_nomfp_bss)    echo "tx=20" ;;                # BSS without MFP
        reassoc_nomfp_bss)  echo "tx=20" ;;
        assoc_client_mfpc)  echo "tx=20" ;;                # client supports MFP
        assoc_unknown_bss)  echo "tx=20" ;;                # nothing heard from the BSS
        assoc_other_ssid)   echo "tx=20 ASSOCSSIDMISMATCH=1/10" ;;  # only another SSID of the BSS has MFPC;
                                                                     # the BSS never named the request's
        assoc_no_ssid)      echo "tx=20 ASSOCSSIDMISMATCH=1/10" ;;  # the same, request without an SSID element
        assoc_bad_ie)       echo "tx=0" ;;                 # IE dissection fails after the RSN element

        eapol_01ff_to_ap)           echo "EAPOLSTAINVALID=1/20" ;;  # the message 3 sent to the AP
        eapol_request_nomic)        echo "EAPOLSTAINVALID=1/15" ;;
        eapol_m2_normal)            echo "" ;;
        eapol_ack_from_ap)          echo "" ;;
        eapol_ack_beaconing_sender) echo "" ;;
        eapol_ack_no_beacons)       echo "" ;;
        eapol_protected)            echo "" ;;

        ft_1100)                    echo "MTWIFIACTIONLEN=1/15" ;;
        ft_400)                     echo "" ;;
        wnm_26)                     echo "MTWIFIACTIONLEN=1/15" ;;
        wnm_27)                     echo "MTWIFIACTIONLEN=1/15" ;;
        wnm_26_cut)                 echo "" ;;     # captured short, sent long
        wnm_26_radiotap)            echo "MTWIFIACTIONLEN=1/15" ;;
        wnm_26_badfcs)              echo "" ;;     # failed FCS check
        btm_short)                  echo "MTWIFIACTIONLEN=1/15" ;;
        gas_ff00)                   echo "MTWIFIACTIONLEN=1/15" ;;
        gas_ok)                     echo "" ;;
        nbr_ssid_34_cat5)           echo "LONGSSID=1/20" ;;
        nbr_ssid_34_cat85)          echo "MTWIFIACTIONLEN=1/15 must=The_category_has_bit_7_set" ;;
        nbr_ssid_32_cat85)          echo "UNPROTROBUSTACTION=1/10" ;;
        wnm_zero_addr3)             echo "MTWIFIACTIONLEN=1/15" ;;
        vht_gid_wrong_dir)          echo "MTWIFIACTIONLEN=1/15" ;;
        vht_gid_ok)                 echo "" ;;
        protected_action_pn)        echo "" ;;     # protected bodies are never read

        cat85_nbr_req_ssid8)        # PoC 09
                                    echo "UNPROTROBUSTACTION=1/10" \
                                         "must=category_0x85,_robust_category_5 must=and_action_4." \
                                         "must=a_request_or_report_a_station_sends" ;;
        cat85_nbr_req_tail)         echo "UNPROTROBUSTACTION=1/10" ;;
        cat85_nbr_req_ssid_overrun) echo "UNPROTROBUSTACTION=1/10" ;;
        cat85_nbr_req_bad_ssid_len) echo "MTWIFIACTIONLEN=1/15 must=The_category_has_bit_7_set" ;;
        cat85_cut_after_action)     echo "UNPROTROBUSTACTION=1/10" ;;  # to the action code
        cat85_cut_after_category)   echo "" ;;
        cat88_sa_query)             echo "UNPROTROBUSTACTION=1/10 must=SA_Query_handler" ;;
        cat86_ft_request)           echo "UNPROTROBUSTACTION=1/10" ;;
        cat86_ft_1100)              echo "MTWIFIACTIONLEN=1/15 must=The_category_has_bit_7_set" ;;
        cat8a_btm_query)            echo "UNPROTROBUSTACTION=1/10" ;;
        cat8a_wnm_sleep)            echo "UNPROTROBUSTACTION=1/10 must=and_action_16." ;;
        cat85_ssid34_noalen)        # MTWIFIACTIONLEN disabled
                                    echo "UNPROTROBUSTACTION=1/10 must=an_SSID_of_34_bytes" \
                                         "must=disabled_or_rate_limited" ;;
        cat85_ssid_rl)              # MTWIFIACTIONLEN limited to 2: the other four fall back
                                    echo "MTWIFIACTIONLEN=2/15 UNPROTROBUSTACTION=4/10" \
                                         "distinct=SSID_of_([0-9]+)_bytes" ;;
        cat8a_passpoint_return)     echo "" ;;     # a Passpoint AP's WNM notification returned
        cat8a_wnm_notify_short)     echo "MTWIFIACTIONLEN=1/15 must=The_category_has_bit_7_set" ;;
        cat8a_wnm_notify_short_noalen) echo "" ;;  # 10/26 isn't a station's action: no fallback
        cat85_rm_request_return)    echo "" ;;     # an AP's request returned by its station
        cat83_addba)                echo "" ;;     # block ack goes both ways
        cat05_nbr_req)              echo "" ;;     # no error bit
        cat85_protected)            echo "" ;;
        cat85_ap_to_sta)            echo "" ;;
        cat84_public)               echo "" ;;     # public isn't robust
        cat85_broadcast)            echo "" ;;
        cat85_from_bssid)           echo "" ;;

        rsn_counts_assoc)           echo "MTWIFIIELEN=1/15" ;;
        rsn_counts_auth)            echo "MTWIFIIELEN=1/15 CLIENTREMOVAL=1/10" ;;  # FT to a network without FT
        owe_dh_200)                 echo "MTWIFIIELEN=1/15" ;;
        owe_dh_ok)                  echo "" ;;
        owe_dh_cut)                 echo "" ;;
        fils_auth)                  echo "" ;;     # group and key fields, ciphertext after the session; FILS offered
        fils_assoc)                 echo "" ;;     # ciphertext after the FILS Session element
        sae_auth)                   echo "" ;;     # SAE commit/confirm and PASN aren't walked; SAE offered
        fils_session_first)         echo "MTWIFIIELEN=1/15" ;;  # a FILS Session element hides nothing

        htop_23)                    echo "BADFIXLENIE=1/15" ;;

        frag_7900)                  echo "MTWIFIFRAG=1/15" ;;
        frag_7800)                  echo "" ;;
        frag_protected_short)       echo "MTWIFIFRAG=1/15" ;;
        frag_protected_ok)          echo "" ;;

        wps_nowps_bss)              echo "WPSASSOCBYPASS=1/10 must=last_cleanly_parsed_beacon_carried_no_WPS" ;;  # (e)
        wps_rsn_nowps_bss)          echo "WPSASSOCBYPASS=1/10 must=and_an_RSN must=WPS_enrollees_send_no_RSN_element" ;;  # (c)
        wps_reassoc_nowps_bss)      echo "WPSASSOCBYPASS=1/15 must=a_reassociation_request must=WPS_element_is_malformed" ;;  # (a)
        wps_sae_only)               echo "WPSASSOCBYPASS=1/15 must=WPS_element_is_malformed" ;;
        wps_sae_only_wps_beacons)   echo "WPSASSOCBYPASS=1/15 must=WPS_element_is_malformed" ;;  # (a) ignores beacon WPS
        wps_mfpr_wps_beacons)       echo "WPSASSOCBYPASS=1/10 must=but_no_RSN must=A_beacon_carried_a_WPS_element" ;;  # (d)
        wps_rsn_wps_bss)            echo "WPSASSOCBYPASS=1/10 must=WPS_enrollees_send_no_RSN_element" ;;  # (c)
        wps_enrollee)               echo "" ;;     # WPS enrollee to a BSS advertising WPS
        wps_left_beacons)           echo "WPSASSOCBYPASS=1/10 must=last_cleanly_parsed_beacon_carried_no_WPS" ;;  # the last beacon decides
        wps_unclean_wps_beacons)    echo "" ;;     # WPS in the newest uncut beacon, partial element after it
        wps_p2p_join)               echo "" ;;     # Wi-Fi Direct join
        wps_p2p_nonp2p_bss)         echo "WPSASSOCBYPASS=1/10" ;;
        wps_cut)                    echo "" ;;
        wps_no_beacons)             echo "" ;;
        wps_open_bss)               echo "" ;;
        wps_beacons_cut)            echo "" ;;     # no profile from cut beacons
        wps_beacons_unclean)        echo "" ;;     # or from beacons with a partial element
        wps_probe_resp_only)        echo "" ;;     # or from probe responses alone
        wps_hidden)                 echo "WPSASSOCBYPASS=1/10 must=hides_its_SSID" ;;
        wps_long_sae_mfpr)          echo "WPSASSOCBYPASS=1/15 must=WPS_goes_with_neither" ;;  # (b): the UUID-E runs past the element
        wps_short_sae)              echo "WPSASSOCBYPASS=1/15 must=WPS_goes_with_neither" ;;  # (b)
        wps_short_psk_rsn_sae_only_bss) echo "WPSASSOCBYPASS=1/15 must=WPS_enrollees_send_no_RSN_element must=where_WPS_isn't_allowed" ;;  # (c) high
        wps_short_no_rsn_sae_only_bss)  echo "WPSASSOCBYPASS=1/15 must=but_no_RSN must=where_WPS_isn't_allowed" ;;  # (d) high
        wps_short_sae_cut_after_rsn_and_wps) echo "WPSASSOCBYPASS=1/15 must=WPS_goes_with_neither" ;;  # (b) on a cut frame
        wps_zero_len_version)       echo "WPSASSOCBYPASS=1/15 must=carry_the_Version_and_Request_Type" ;;  # (a)
        wps_enrollee_wpa2)          echo "" ;;     # wpa_supplicant's element
        wps_min_cut)                echo "" ;;     # the WPS element is where the capture cut
        wps_min_open_bss)           echo "WPSASSOCBYPASS=1/15 must=WPS_element_is_malformed" ;;  # (a) ignores the BSS profile
        wps_forged_open_probe_resp) echo "WPSASSOCBYPASS=1/15 must=WPS_element_is_malformed" ;;  # (a), PoC 05
        wps_forged_p2p_probe_resp)  echo "WPSASSOCBYPASS=1/10 must=WPS_enrollees_send_no_RSN_element" ;;  # (c), 01-B
        wps_forged_psk_probe_resp_sae_bss) echo "WPSASSOCBYPASS=1/15 must=but_no_RSN must=where_WPS_isn't_allowed" ;;  # (d) high
        wps_decoy_psk_rsn_then_sae) echo "WPSASSOCBYPASS=1/15 MTWIFIIELEN=1/15 must=WPS_goes_with_neither" ;;  # (b)
        wps_p2p_sae_go)             echo "" ;;     # Wi-Fi Direct R2 provisioning and join
        wps_sae_transition_wps_bss) echo "WPSASSOCBYPASS=1/10 must=some_transition-mode_clients" ;;  # (b) medium
        wps_rsn_beacons_cut)        echo "" ;;     # (c) needs a clean beacon
        rsn_dup_assoc)              echo "MTWIFIIELEN=1/15 must=carries_2_RSN_elements" ;;
        rsn_dup_decoy_sae_caps0)    echo "MTWIFIIELEN=1/15 NOCLIENTMFP=1 must=carries_2_RSN_elements" ;;  # the IE dissector keeps the last RSN

        # OWE among several AKMs is MULTIAKMASSOC's
        owe_psk_owe)                echo "MULTIAKMASSOC=1/15 must=lists_2_AKM_suites_(00-0F-AC:2,_00-0F-AC:18)" \
                                         "must=management_frame_protection_capability_set_it_panics" ;;
        owe_psk_owe_cut)            echo "MULTIAKMASSOC=1/15 must=lists_2_AKM_suites" \
                                         "must=when_a_Diffie-Hellman_element_was_sent" ;;  # absence unknown
        owe_nodh)                   echo "OWEASSOCCRASH=1/20 must=selects_OWE must=as_it_is_here" ;;
        owe_sae_owe_then_wps)       echo "MULTIAKMASSOC=1/15 WPSASSOCBYPASS=1/15" ;;
        owe_sae_owe_wps_one_frame)  echo "MULTIAKMASSOC=1/15 WPSASSOCBYPASS=1/15 must=WPS_goes_with_neither" ;;
        wps_tail_dd|wps_tail_30|wps_tail_ff05|wps_tail_dd04|wps_swallowed)
                                    echo "WPSASSOCBYPASS=1/15 must=WPS_element_is_malformed" ;;
        owe_nodh_tail_dd|owe_nodh_tail_30|owe_nodh_tail_ff05|owe_nodh_tail_dd04|owe_nodh_swallowed)
                                    echo "OWEASSOCCRASH=1/20 must=selects_OWE" ;;
        auth_protected)             echo "CLIENTREMOVAL=1/10 must=has_the_Protected_bit_set" ;;  # body not read

        # CLIENTREMOVAL
        auth_alg1_rsn)              echo "CLIENTREMOVAL=1/10 must=names_shared_key_authentication" \
                                         "must=Likely_an_attempt_to_remove_client_$CLIENT" ;;  # PoC 07
        auth_alg1_seq3_rsn)         echo "CLIENTREMOVAL=1/10 must=names_shared_key_authentication" ;;
        auth_alg3_psk_bss)          echo "CLIENTREMOVAL=1/10 must=names_SAE_authentication_(algorithm_3)" ;;
        auth_alg2_no_ft_bss)        echo "CLIENTREMOVAL=1/10 must=names_FT_authentication_(algorithm_2)" ;;
        auth_alg4_no_fils_bss)      echo "CLIENTREMOVAL=1/10 must=names_FILS_shared_key_authentication" ;;
        auth_alg6_open_bss)         echo "CLIENTREMOVAL=1/10 must=names_FILS_public_key_authentication" ;;
        auth_alg_reserved|auth_alg_reserved_no_beacon)
                                    echo "CLIENTREMOVAL=1/10 must=names_authentication_algorithm_4660,_an_unassigned_number." ;;
        auth_alg10_unassigned)      echo "CLIENTREMOVAL=1/10 must=names_authentication_algorithm_10,_an_unassigned_number." ;;
        auth_alg1_rsno_bss)         echo "CLIENTREMOVAL=1/10 must=names_shared_key_authentication" ;;  # override elements don't hide 1
        auth_alg3_rsno_probe_resp_psk_bss) echo "CLIENTREMOVAL=1/10 must=names_SAE_authentication" ;;
        auth_protected_iv_alg1)     echo "CLIENTREMOVAL=1/10 must=has_the_Protected_bit_set" ;;
        auth_alg1_tail)             echo "CLIENTREMOVAL=1/10" ;;
        auth_alg1_cut_after_status) echo "CLIENTREMOVAL=1/10" ;;
        auth_alg3_forged_sae_probe_resp) echo "CLIENTREMOVAL=1/10 must=names_SAE_authentication" ;;
        auth_alg1_wep_bss)          echo "" ;;
        auth_alg1_rsn_wep_group)    echo "" ;;
        auth_alg1_no_beacon)        echo "" ;;
        auth_alg1_protected_seq3_wep_bss) echo "" ;;
        auth_alg0_rsn)              echo "" ;;
        auth_alg7_pasn)             echo "" ;;
        auth_alg_vendor)            echo "" ;;
        auth_alg8_1x)               echo "" ;;     # 802.11bi assigns 8 and 9
        auth_alg9_eppke)            echo "" ;;
        auth_alg3_rsno_bss)         echo "" ;;     # WPA3 compatibility mode: SAE in the RSN Override element
        auth_alg2_rsno_bss)         echo "" ;;
        auth_alg3_psk_probe_resp_rsno_bss) echo "" ;;
        auth_alg3_sae_bss)          echo "" ;;
        auth_alg3_ft_sae_bss)       echo "" ;;
        auth_alg2_ft_bss)           echo "" ;;
        auth_alg3_unknown_akm_bss)  echo "" ;;     # a suite of unknown use may authenticate with SAE
        auth_alg3_probe_resp_only)  echo "" ;;     # no beacon
        auth_alg1_cut_in_status)    echo "" ;;     # the algorithm isn't read from a frame cut before it ends
        auth_alg1_from_ap)          echo "" ;;
        auth_alg1_not_to_bssid)     echo "" ;;
        auth_alg2_open_bss)         echo "CLIENTREMOVAL=1/10 must=using_it_and_has_no_Mobility_Domain_element." ;;
        auth_alg2_open_mde_probe_resp) echo "CLIENTREMOVAL=1/10 must=using_it_and_has_no_Mobility_Domain_element." ;;
        auth_alg2_open_mde_bss)     echo "" ;;     # a Mobility Domain element offers FT without RSN

        # SAEASSOCNOMFP
        sae_assoc_caps0_sae_only_bss)  echo "SAEASSOCNOMFP=1/10 NOCLIENTMFP=1" \
                                            "must=selecting_SAE_without_management_frame_protection" \
                                            "must=beacon_says_it_requires_management_frame_protection" ;;  # PoC 02
        sae_assoc_caps0_sae_mfpc_bss)  echo "SAEASSOCNOMFP=1/10 NOCLIENTMFP=1" \
                                            "must=says_it_allows_only_SAE_and_OWE,_and_WPA3_requires_SAE_clients_to_use" ;;
        # Several AKMs are MULTIAKMASSOC's
        psk_sae_assoc_caps0)           echo "MULTIAKMASSOC=1/15 NOCLIENTMFP=1 must=with_SAE_listed" ;;  # PoC 02
        psk_sae_assoc_caps0_no_beacon) echo "MULTIAKMASSOC=1/15 must=with_SAE_listed" ;;
        sae_assoc_caps0_cut)           echo "SAEASSOCNOMFP=1/10" ;;  # NOCLIENTMFP needs whole tags
        sae_assoc_caps0_tail)          echo "SAEASSOCNOMFP=1/10" ;;
        sae_reassoc_caps0)             echo "SAEASSOCNOMFP=1/10 NOCLIENTMFP=1 must=a_reassociation_request" ;;
        sae_assoc_caps0_forged_probe_resp) echo "SAEASSOCNOMFP=1/10 NOCLIENTMFP=1" ;;
        sae_assoc_caps0_transition_bss) echo "NOCLIENTMFP=1" ;;  # SAE clients without MFP may join
        sae_assoc_mfpc)                echo "" ;;
        sae_assoc_caps_absent)         echo "" ;;
        sae_owe_caps0)                 echo "MULTIAKMASSOC=1/15 NOCLIENTMFP=1 must=with_OWE_listed must=with_SAE_listed" ;;
        # No stand-in: neither OWEASSOCCRASH disabled nor rate limited makes SAEASSOCNOMFP report it
        sae_owe_caps0_noowe)           echo "MULTIAKMASSOC=1/15 NOCLIENTMFP=1" ;;
        sae_owe_caps0_owe_rl)          echo "MULTIAKMASSOC=2/15 NOCLIENTMFP=1" ;;  # burst 2/sec
        sae_assoc_caps0_no_beacon)     echo "" ;;
        sae_assoc_rsn_cut)             echo "" ;;
        sae_assoc_caps0_not_to_bssid)  echo "NOCLIENTMFP=1" ;;  # NOCLIENTMFP doesn't check the receiver
        wps_self_addressed)         echo "WPSASSOCBYPASS=1/10" ;;
        owe_client_dh)              echo "" ;;
        owe_cut_nodh)               echo "" ;;

        # FOURADDREAPOL
        # High only when address 4 is a client Kismet has seen associated with address 1
        fouraddr_eapol_spoof)       echo "FOURADDREAPOL=1/15 must=naming_${VICTIM}_as_its_source_address" \
                                         "must=${VICTIM}_is_a_client_Kismet_has_seen_associated_with_$AP" \
                                         "must=Likely_an_attempt_to_remove_client_$VICTIM" \
                                         "other=$VICTIM" ;;  # PoC 08, the victim seen first
        fouraddr_eapol_mlo)         echo "FOURADDREAPOL=1/5 must=naming_${STA_MLD}_as_its_source_address" \
                                         "must=an_address_Kismet_hasn't_seen_associated_with_$AP" \
                                         "must=Wi-Fi_7_multi-link_(MLO)_station" "other=$STA_MLD" ;;
        fouraddr_eapol_wired_supplicant) echo "FOURADDREAPOL=1/5 must=wired_802.1X_supplicant" \
                                         "other=$WIRED_PC" ;;
        fouraddr_eapol_zero_a4)     echo "" ;;
        fouraddr_eapol_group_a4)    echo "" ;;
        # The frame-shape positives: no earlier frame from the victim
        fouraddr_eapol_tail)        echo "FOURADDREAPOL=1/5" ;;
        fouraddr_eapol_cut_after_ethertype) echo "FOURADDREAPOL=1/5" ;;
        fouraddr_eapol_nonqos)      echo "FOURADDREAPOL=1/5" ;;
        fouraddr_eapol_htc)         echo "FOURADDREAPOL=1/5" ;;
        fouraddr_eapol_key_ack)     echo "FOURADDREAPOL=1/5" ;;  # EAPOLSTAINVALID looks at 3-address frames only
        fouraddr_eapol_cut_in_ethertype) echo "" ;;
        fouraddr_eapol_a4_eq_a2)    echo "" ;;     # WDS, 4-address client or mesh EAPOL
        fouraddr_eapol_relay)       echo "" ;;     # 802.1X passthrough to the PAE group address
        fouraddr_eapol_group_ra)    echo "" ;;
        fouraddr_eapol_protected)   echo "" ;;     # 02 --four-address can't be told apart
        fouraddr_eapol_pn_llc)      echo "" ;;
        fouraddr_arp)               echo "" ;;
        fouraddr_eapol_null)        echo "" ;;

        # UNPROTDATARSN; run with dot11.ids.unprot_data=true except unprot_arp_rsn_off
        unprot_arp_rsn)             echo "UNPROTDATARSN=1/10 must=data_frame_(ethertype_0x0806)" ;;  # PoC 04, 01 --arp
        unprot_arp_tail)            echo "UNPROTDATARSN=1/10" ;;
        unprot_arp_cut_after_ethertype) echo "UNPROTDATARSN=1/10" ;;
        unprot_ipv4_qos)            echo "UNPROTDATARSN=1/10 must=data_frame_(ethertype_0x0800)" ;;
        unprot_arp_forged_open_probe_resp) echo "UNPROTDATARSN=1/10" ;;
        unprot_frag_7900)           echo "UNPROTDATARSN=1/10 MTWIFIFRAG=1/15" ;;  # two different tells
        unprot_arp_rsn_off)         echo "" ;;     # off by default
        unprot_arp_cut_in_ethertype) echo "" ;;
        unprot_eapol)               echo "" ;;
        unprot_preauth)             echo "" ;;
        unprot_tdls)                echo "" ;;
        unprot_null)                echo "" ;;
        unprot_arp_open_bss)        echo "" ;;
        unprot_arp_probe_resp_only) echo "" ;;     # needs a beacon
        unprot_protected_arp)       echo "" ;;
        unprot_from_ap)             echo "" ;;
        unprot_later_fragment)      echo "" ;;

        # RADARREPORT
        radar_report)               echo "RADARREPORT=1/5 must=saying_it_detected_radar" ;;
        radar_report_tail)          echo "RADARREPORT=1/5" ;;
        radar_report_cut_after_map) echo "RADARREPORT=1/5" ;;
        radar_report_cat80)         echo "UNPROTROBUSTACTION=1/10" ;;
        radar_report_cut_before_map) echo "" ;;
        radar_report_protected)     echo "" ;;
        measurement_report_no_radar) echo "" ;;
        radar_report_ap_to_sta)     echo "" ;;
        radar_report_broadcast)     echo "" ;;
        radar_tpc_report)           echo "" ;;

        # MULTIAKMASSOC (PiSKuit PoC 10)
        multiakm_dpp)               echo "MULTIAKMASSOC=1/15 must=lists_2_AKM_suites_(00-0F-AC:2,_50-6F-9A:2)" \
                                         "must=with_DPP_listed" ;;
        multiakm_dpp_pmf)           echo "MULTIAKMASSOC=1/15 must=with_DPP_listed" ;;
        multiakm_dpp_reassoc)       echo "MULTIAKMASSOC=1/15 must=Reassociation_request_from" ;;
        multiakm_owe_nodh)          echo "MULTIAKMASSOC=1/15 must=no_Diffie-Hellman_element_it_uses_an_all-zero_key" ;;
        multiakm_owe_mfpc)          echo "MULTIAKMASSOC=1/15 must=it_panics_building_message_1" ;;
        multiakm_owe_dh)            echo "MULTIAKMASSOC=1/15 must=runs_an_OWE_exchange_on_a_password_network" ;;
        multiakm_sae_primer)        echo "MULTIAKMASSOC=1/15 NOCLIENTMFP=1 must=with_SAE_listed" ;;  # PoC 02
        multiakm_generic)           echo "MULTIAKMASSOC=1/5 must=lists_2_AKM_suites_(00-0F-AC:2,_00-0F-AC:6)" \
                                         "must=none_of_these_is_one_the_published_attacks_use" ;;
        multiakm_m2_only)           echo "MULTIAKMASSOC=1/15 must=Message_2_of_the_4-way_handshake_from" \
                                         "must=carries_a_copy_of_its_RSN_element" \
                                         "must=key_descriptor_version_is_0" ;;
        multiakm_m2_qos)            echo "MULTIAKMASSOC=1/15 must=carries_a_copy_of_its_RSN_element" ;;
        multiakm_m2_secure)         echo "MULTIAKMASSOC=1/15 must=Message_2_repeats_the_association_request's_list" ;;
        multiakm_m2_two_rsn)        echo "MULTIAKMASSOC=1/15 must=carries_2_RSN_elements_in_its_key_data" ;;
        multiakm_m2_two_mics)       echo "MULTIAKMASSOC=1/15 must=with_DPP_listed" ;;
        multiakm_assoc_and_m2)      echo "MULTIAKMASSOC=2/15 must=Association_request_from must=Message_2_of_the" ;;
        multiakm_low_flood)         echo "MULTIAKMASSOC=2 must=none_of_these_is_one_the_published_attacks_use" \
                                         "must=with_DPP_listed" ;;
        multiakm_dpp_single)        echo "" ;;
        multiakm_m2_from_ap)        echo "" ;;
        multiakm_m2_protected)      echo "" ;;
        multiakm_m4)                echo "" ;;
        multiakm_m2_not_to_ap)      echo "" ;;
        multiakm_m2_cut)            echo "" ;;

        # OWEDHBADPOINT (PiSKuit PoC 10 --akm owe-badx)
        owe_badx_psk)               echo "OWEDHBADPOINT=1/15 MULTIAKMASSOC=1/15" \
                                         "must=public_key_for_group_19_whose_x_coordinate_has_no_point_on_the_curve" \
                                         "must=keeps_beaconing,_and_needs_a_power_cycle" \
                                         "must=runs_an_OWE_exchange_on_a_password_network" ;;
        owe_badx_owe_only)          echo "OWEDHBADPOINT=1/15 must=Association_request_from" ;;
        owe_badx_reassoc)           echo "OWEDHBADPOINT=1/15 must=Reassociation_request_from" ;;
        owe_badx_p384)              echo "OWEDHBADPOINT=1/15 must=for_group_20_whose_x_coordinate_has_no_point" ;;
        owe_badx_p521)              echo "OWEDHBADPOINT=1/15 must=for_group_21_whose_x_coordinate_has_no_point" ;;
        owe_x_ge_p)                 echo "OWEDHBADPOINT=1/15" \
                                         "must=carries_a_malformed_OWE_Diffie-Hellman_public_key_for_group_19:_its_x_coordinate_is_not_below" ;;
        owe_x_ge_p_p521)            echo "OWEDHBADPOINT=1/15 must=is_not_below_the_field_prime" ;;
        owe_badx_tail)              echo "OWEDHBADPOINT=1/15" ;;
        owe_badx_radiotap)          echo "OWEDHBADPOINT=1/15 must=did_not_report_whether_the_frame's_FCS_was_valid" ;;
        owe_badx_cut_after)         echo "OWEDHBADPOINT=1/15" ;;  # the element is whole
        owe_badx_budget)            echo "OWEDHBADPOINT=2-4/15" ;;  # 2 checks a second, 20 keys
        # A request with more than one OWE element raises MTWIFIIELEN once, with any length fault
        owe_dup_badx_second)        echo "OWEDHBADPOINT=1/15 MTWIFIIELEN=1/15" \
                                         "must=for_group_19_whose_x_coordinate_has_no_point" \
                                         "must=carries_2_OWE_Diffie-Hellman_parameter_elements,_where_a_station_sends_one." ;;
        owe_dup_long_second)        echo "MTWIFIIELEN=1/15 must=public_key_of_197_bytes_is_the_wrong_size" \
                                         "must=It_carries_2_OWE_Diffie-Hellman_parameter_elements,_where" ;;
        owe_dup_badx_both)          echo "OWEDHBADPOINT=1/15 MTWIFIIELEN=1/15 must=for_group_19_whose" ;;  # one a frame
        owe_dup_long_then_badx)     echo "MTWIFIIELEN=1/15 OWEDHBADPOINT=1/15" ;;
        owe_dup_badx_middle)        echo "MTWIFIIELEN=1/15" ;;  # only the first and last key are curve checked
        # 100 requests of 59 valid keys each, then a bad key: one budget unit a request
        owe_multi_flood)            echo "OWEDHBADPOINT=1/15 MTWIFIIELEN=1-10/15 must=carries_59_OWE" ;;
        owe_multi_flood_hi)         echo "OWEDHBADPOINT=1/15 MTWIFIIELEN=1-10/15" ;;
        owe_two_sources)            echo "OWEDHBADPOINT=1/15" ;;  # a flood on one source, the bad key on another

        # SAEOPENLOGIN (PiSKuit PoC 11 step 4, PoC 03, PoC 02)
        sae_open_login)             echo "SAEOPENLOGIN=1/15 must=an_association_request_selecting_SAE_alone_with_no_PMKID_2_ms_after" ;;
        sae_open_login_poc11)       echo "SAEOPENLOGIN=1/15 must=came_1_s_before_the_open_system_authentication" ;;
        sae_open_login_after_victim_sae)
                                    echo "SAEOPENLOGIN=1/15 must=came_1_s_before_the_open_system_authentication" ;;
        sae_open_login_transition)  echo "SAEOPENLOGIN=1/10" ;;
        sae_open_login_reassoc)     echo "SAEOPENLOGIN=1/15 must=a_reassociation_request" ;;
        sae_open_login_sae_ext)     echo "SAEOPENLOGIN=1/15" ;;
        sae_open_login_pmkid0)      echo "SAEOPENLOGIN=1/15" ;;
        sae_open_login_window_edge) echo "SAEOPENLOGIN=1/15 must=no_PMKID_3000_ms_after" ;;
        # No suppression either way
        sae_open_login_poc02_default)
                                    echo "SAEOPENLOGIN=1/15 SAEASSOCNOMFP=1/10 NOCLIENTMFP=1" ;;
        sae_open_login_poc02_transition)
                                    echo "SAEOPENLOGIN=1/10 MULTIAKMASSOC=1/15 WPSASSOCBYPASS=1/15 NOCLIENTMFP=1" ;;
        sae_login_normal)           echo "" ;;
        sae_login_pmksa)            echo "" ;;
        sae_login_pmksa_fallback)   echo "" ;;  # its SAE frames missed: the PMKID request counts
        sae_login_ap_sae_only)      echo "" ;;  # the client's SAE frames missed; the AP's confirm counts
        sae_open_login_ap_commit_only)     echo "SAEOPENLOGIN=1/15" ;;
        sae_open_login_ap_confirm_refused) echo "SAEOPENLOGIN=1/15" ;;
        sae_open_login_retry)       echo "SAEOPENLOGIN=1/15" ;;  # repeats 1.5 s and 2.9 s later
        sae_open_login_rsn_stray_byte) echo "SAEOPENLOGIN=1/15" ;;  # the AP reads no PMKID
        sae_login_aud_stray_byte)   echo "SAEOPENLOGIN=1/15" ;;
        # Audit (kismet-audit round 1): forged or unanswered frames don't quiet it
        sae_login_aud_forged_ap)    echo "SAEOPENLOGIN=1/15" ;;
        sae_login_aud_immediate)    echo "SAEOPENLOGIN=1/15 must=came_under_1_s_before" ;;
        sae_login_aud_junk_alg)     echo "SAEOPENLOGIN=1/15 CLIENTREMOVAL=1" ;;
        sae_login_ft_sae)           echo "" ;;
        sae_login_dpp)              echo "" ;;
        sae_login_open_refused)     echo "" ;;
        sae_login_ml)               echo "" ;;
        sae_login_late)             echo "" ;;  # 3001 ms
        sae_login_no_beacon)        echo "" ;;
        sae_login_psk_bss)          echo "" ;;
        sae_login_not_to_bssid)     echo "" ;;
        sae_login_two_akms)         echo "MULTIAKMASSOC=1/5" ;;
        sae_open_login_cut_after_rsn) echo "SAEOPENLOGIN=1/15" ;;
        sae_login_rsn_cut)          echo "" ;;

        # ASSOCSSIDMISMATCH (PiSKuit PoC 12)
        ssid_mismatch)              echo "ASSOCSSIDMISMATCH=1/10 must=naming_SSID_'x' must=has_been_seen_with_another_BSSID." \
                                         "must=Kismet_had_no_record_of_the_station_with_this_BSSID_before_the_request." ;;
        ssid_mismatch_own_ssid)     echo "ASSOCSSIDMISMATCH=1/10 must=has_been_seen_with_another_BSSID." ;;
        ssid_mismatch_reassoc)      echo "ASSOCSSIDMISMATCH=1/10 must=a_reassociation_request" ;;
        ssid_mismatch_hidden_named) echo "ASSOCSSIDMISMATCH=1/10" ;;
        ssid_mismatch_mbssid)       echo "ASSOCSSIDMISMATCH=1/10 bssid=02:00:5E:10:00:03" ;;
        ssid_mismatch_cut)          echo "ASSOCSSIDMISMATCH=1/10" ;;  # captured short after the SSID
        ssid_mismatch_bad_tail)     echo "ASSOCSSIDMISMATCH=1/10" ;;  # an overrunning element after it
        ssid_empty_request)         echo "ASSOCSSIDMISMATCH=1/10 must=naming_SSID_(empty)," ;;
        ssid_nul_request)           echo "ASSOCSSIDMISMATCH=1/10 must=naming_SSID_(all_NUL_bytes)," ;;
        ssid_aud_long_ssid)         echo "ASSOCSSIDMISMATCH=1/10 LONGSSID=1 notext=LONGSSID must=naming_SSID_(over_32_bytes)," ;;
        ssid_missing)               echo "ASSOCSSIDMISMATCH=1/10 must=naming_SSID_(no_SSID_element)," ;;
        ssid_aud_dup_ssid)          echo "ASSOCSSIDMISMATCH=1/10 must=naming_SSID_'x'_in_the_last_of_its_2_SSID_elements" ;;
        ssid_dup_first_unknown)     echo "ASSOCSSIDMISMATCH=1/10 must=naming_SSID_'x'_in_the_first_of_its_3_SSID_elements" ;;
        ssid_aud_hostile_ssid)      echo "ASSOCSSIDMISMATCH=1/10" ;;
        ssid_aud_full_map)          echo "ASSOCSSIDMISMATCH=1/10" ;;  # a full list doesn't hide an SSID never named
        ssid_empty_last)            echo "ASSOCSSIDMISMATCH=1/10 must=naming_SSID_'x'_in_the_first_of_its_2_SSID_elements" ;;
        ssid_match)                 echo "" ;;
        ssid_roam)                  echo "" ;;
        ssid_hidden_unnamed)        echo "" ;;
        ssid_probe_resp_only_match) echo "" ;;
        ssid_multi_ssid)            echo "" ;;
        ssid_mbssid_match)          echo "" ;;
        ssid_s1g)                   echo "" ;;
        ssid_no_beacon)             echo "" ;;
        ssid_not_to_bssid)          echo "" ;;
        ssid_dup_known)             echo "" ;;  # only the first and last are read
        ssid_missing_bad_tail)      echo "" ;;
        ssid_full_map)              echo "" ;;  # an SSID left out of the full list
        ssid_full_map_evicted)      echo "" ;;  # an SSID evicted from it
        ssid_aud_trailing_zero)     echo "" ;;  # 00 00 at the end reads as an empty last SSID element
        owe_valid_flood)            echo "" ;;
        owe_valid_g19)              echo "" ;;
        owe_valid_g20)              echo "" ;;
        owe_valid_g21)              echo "" ;;
        owe_valid_psk_owe)          echo "MULTIAKMASSOC=1/15" ;;
        owe_badx_cut)               echo "" ;;     # cut inside the element
        owe_badx_off)               echo "" ;;     # dot11.ids.owe_point_checks=0
        owe_badx_badfcs)            echo "" ;;     # failed FCS check
        owe_badx_group22)           echo "" ;;
        owe_badx_assoc_resp)        echo "" ;;
        *)                          echo "unknown" ;;
    esac
}
ORDER="assoc_mfpc_bss reassoc_mfpc_bss assoc_mfpr_bss hidden_probe_resp hidden_beacon assoc_nomfp_bss
       reassoc_nomfp_bss assoc_client_mfpc assoc_unknown_bss assoc_other_ssid assoc_no_ssid assoc_bad_ie
       eapol_01ff_to_ap eapol_request_nomic eapol_m2_normal eapol_ack_from_ap eapol_ack_beaconing_sender
       eapol_ack_no_beacons eapol_protected
       ft_1100 ft_400 wnm_26 wnm_27 wnm_26_cut wnm_26_radiotap wnm_26_badfcs btm_short gas_ff00 gas_ok
       nbr_ssid_34_cat5 nbr_ssid_34_cat85 nbr_ssid_32_cat85 wnm_zero_addr3 vht_gid_wrong_dir vht_gid_ok
       protected_action_pn
       cat85_nbr_req_ssid8 cat85_nbr_req_tail cat85_nbr_req_ssid_overrun cat85_nbr_req_bad_ssid_len
       cat85_cut_after_action cat85_cut_after_category cat88_sa_query cat86_ft_request cat86_ft_1100
       cat8a_btm_query cat8a_wnm_sleep cat85_ssid34_noalen cat85_ssid_rl cat8a_passpoint_return
       cat8a_wnm_notify_short cat8a_wnm_notify_short_noalen cat85_rm_request_return cat83_addba
       cat05_nbr_req cat85_protected cat85_ap_to_sta cat84_public cat85_broadcast cat85_from_bssid
       rsn_counts_assoc rsn_counts_auth owe_dh_200 owe_dh_ok owe_dh_cut fils_auth fils_assoc sae_auth
       fils_session_first
       htop_23
       frag_7900 frag_7800 frag_protected_short frag_protected_ok
       wps_nowps_bss wps_rsn_nowps_bss wps_reassoc_nowps_bss wps_sae_only wps_sae_only_wps_beacons
       wps_mfpr_wps_beacons wps_rsn_wps_bss wps_enrollee wps_left_beacons wps_unclean_wps_beacons wps_p2p_join
       wps_p2p_nonp2p_bss wps_cut wps_no_beacons wps_open_bss wps_beacons_cut wps_beacons_unclean
       wps_probe_resp_only wps_hidden
       wps_long_sae_mfpr wps_short_sae wps_short_psk_rsn_sae_only_bss wps_short_no_rsn_sae_only_bss
       wps_short_sae_cut_after_rsn_and_wps wps_zero_len_version wps_enrollee_wpa2 wps_min_cut wps_min_open_bss
       rsn_dup_assoc rsn_dup_decoy_sae_caps0 owe_sae_owe_wps_one_frame
       wps_forged_open_probe_resp wps_forged_p2p_probe_resp wps_forged_psk_probe_resp_sae_bss
       wps_decoy_psk_rsn_then_sae wps_p2p_sae_go
       wps_sae_transition_wps_bss wps_rsn_beacons_cut
       wps_tail_dd wps_tail_30 wps_tail_ff05 owe_nodh_tail_dd owe_nodh_tail_30 owe_nodh_tail_ff05
       wps_swallowed owe_nodh_swallowed wps_tail_dd04 owe_nodh_tail_dd04
       auth_protected wps_self_addressed
       owe_psk_owe owe_psk_owe_cut owe_nodh owe_sae_owe_then_wps owe_client_dh owe_cut_nodh
       auth_alg1_rsn auth_alg1_seq3_rsn auth_alg3_psk_bss auth_alg2_no_ft_bss auth_alg4_no_fils_bss
       auth_alg6_open_bss auth_alg_reserved auth_alg_reserved_no_beacon auth_protected_iv_alg1 auth_alg1_tail
       auth_alg1_cut_after_status auth_alg3_forged_sae_probe_resp
       auth_alg1_wep_bss auth_alg1_rsn_wep_group auth_alg1_no_beacon auth_alg1_protected_seq3_wep_bss
       auth_alg0_rsn auth_alg7_pasn auth_alg_vendor auth_alg3_sae_bss auth_alg3_ft_sae_bss auth_alg2_ft_bss
       auth_alg3_unknown_akm_bss auth_alg3_probe_resp_only auth_alg1_cut_in_status auth_alg1_from_ap
       auth_alg1_not_to_bssid
       auth_alg10_unassigned auth_alg1_rsno_bss auth_alg3_rsno_probe_resp_psk_bss auth_alg8_1x auth_alg9_eppke
       auth_alg3_rsno_bss auth_alg2_rsno_bss auth_alg3_psk_probe_resp_rsno_bss
       auth_alg2_open_bss auth_alg2_open_mde_bss auth_alg2_open_mde_probe_resp
       sae_assoc_caps0_sae_only_bss sae_assoc_caps0_sae_mfpc_bss psk_sae_assoc_caps0 psk_sae_assoc_caps0_no_beacon
       sae_assoc_caps0_cut sae_assoc_caps0_tail sae_reassoc_caps0 sae_assoc_caps0_forged_probe_resp
       sae_assoc_caps0_transition_bss sae_assoc_mfpc sae_assoc_caps_absent sae_owe_caps0 sae_assoc_caps0_no_beacon
       sae_assoc_rsn_cut sae_assoc_caps0_not_to_bssid sae_owe_caps0_noowe sae_owe_caps0_owe_rl
       fouraddr_eapol_spoof fouraddr_eapol_tail fouraddr_eapol_cut_after_ethertype fouraddr_eapol_nonqos
       fouraddr_eapol_htc fouraddr_eapol_key_ack fouraddr_eapol_cut_in_ethertype fouraddr_eapol_a4_eq_a2
       fouraddr_eapol_relay fouraddr_eapol_group_ra fouraddr_eapol_protected fouraddr_eapol_pn_llc fouraddr_arp
       fouraddr_eapol_null fouraddr_eapol_mlo fouraddr_eapol_wired_supplicant fouraddr_eapol_zero_a4
       fouraddr_eapol_group_a4
       unprot_arp_rsn unprot_arp_tail unprot_arp_cut_after_ethertype unprot_ipv4_qos
       unprot_arp_forged_open_probe_resp unprot_frag_7900 unprot_arp_rsn_off unprot_arp_cut_in_ethertype
       unprot_eapol unprot_preauth unprot_tdls unprot_null unprot_arp_open_bss unprot_arp_probe_resp_only
       unprot_protected_arp unprot_from_ap unprot_later_fragment
       radar_report radar_report_tail radar_report_cut_after_map radar_report_cat80 radar_report_cut_before_map
       radar_report_protected measurement_report_no_radar radar_report_ap_to_sta radar_report_broadcast
       radar_tpc_report
       multiakm_dpp multiakm_dpp_pmf multiakm_dpp_reassoc multiakm_owe_nodh multiakm_owe_mfpc multiakm_owe_dh
       multiakm_sae_primer multiakm_generic multiakm_m2_only multiakm_m2_qos multiakm_m2_secure
       multiakm_m2_two_rsn multiakm_m2_two_mics multiakm_assoc_and_m2 multiakm_low_flood multiakm_dpp_single
       multiakm_m2_from_ap multiakm_m2_protected multiakm_m4 multiakm_m2_not_to_ap multiakm_m2_cut
       owe_badx_psk owe_badx_owe_only owe_badx_reassoc owe_badx_p384 owe_badx_p521 owe_x_ge_p owe_x_ge_p_p521
       owe_badx_tail owe_badx_radiotap owe_badx_cut_after owe_badx_budget owe_valid_flood owe_valid_g19 owe_valid_g20
       owe_valid_g21 owe_valid_psk_owe owe_badx_cut owe_badx_off owe_badx_badfcs owe_badx_group22
       owe_badx_assoc_resp owe_dup_badx_second owe_dup_long_second owe_dup_badx_both owe_dup_long_then_badx
       owe_two_sources owe_dup_badx_middle owe_multi_flood owe_multi_flood_hi
       sae_open_login sae_open_login_poc11 sae_open_login_after_victim_sae sae_open_login_transition
       sae_open_login_reassoc sae_open_login_sae_ext sae_open_login_pmkid0 sae_open_login_window_edge
       sae_open_login_poc02_default sae_open_login_poc02_transition
       sae_login_normal sae_login_pmksa sae_login_pmksa_fallback sae_login_ap_sae_only sae_login_ft_sae
       sae_login_dpp sae_login_open_refused sae_login_ml sae_login_late sae_login_no_beacon sae_login_psk_bss
       sae_login_not_to_bssid sae_login_two_akms sae_open_login_cut_after_rsn sae_login_rsn_cut
       sae_open_login_ap_commit_only sae_open_login_ap_confirm_refused sae_open_login_retry
       sae_open_login_rsn_stray_byte sae_login_aud_forged_ap sae_login_aud_immediate sae_login_aud_junk_alg
       sae_login_aud_stray_byte
       ssid_mismatch ssid_mismatch_own_ssid ssid_mismatch_reassoc ssid_mismatch_hidden_named ssid_mismatch_mbssid
       ssid_mismatch_cut ssid_mismatch_bad_tail ssid_empty_request ssid_nul_request ssid_aud_long_ssid
       ssid_missing ssid_aud_dup_ssid ssid_dup_first_unknown ssid_aud_hostile_ssid ssid_aud_full_map ssid_empty_last
       ssid_match ssid_roam ssid_hidden_unnamed ssid_probe_resp_only_match ssid_multi_ssid ssid_mbssid_match
       ssid_s1g ssid_no_beacon ssid_not_to_bssid ssid_dup_known ssid_missing_bad_tail ssid_full_map
       ssid_full_map_evicted ssid_aud_trailing_zero"

extra() {
    [ -n "$GLOBAL_LOCK" ] && echo "dot11.global_device_lock=true"
    case "$1" in
        unprot_arp_rsn_off) ;;
        unprot_*)
            printf "dot11.ids.unprot_data=true\n" ;;
        *_noalen)
            printf "alerts.rate.mtwifiactionlen.limit=0/min\n"
            printf "alerts.rate.mtwifiactionlen.burst=0/sec\n" ;;
        *_rl)
            printf "alerts.rate.mtwifiactionlen.limit=2/min\n"
            printf "alerts.rate.mtwifiactionlen.burst=10/sec\n"
            printf "alerts.rate.unprotrobustaction.limit=100/min\n"
            printf "alerts.rate.unprotrobustaction.burst=100/sec\n" ;;
        *_noowe)
            printf "alerts.rate.oweassoccrash.limit=0/min\n"
            printf "alerts.rate.oweassoccrash.burst=0/sec\n" ;;
        owe_badx_off)
            printf "dot11.ids.owe_point_checks=0\n" ;;
        ssid_full_map|ssid_full_map_evicted)
            printf "dot11.ssids.max_per_device=2\n" ;;
        owe_badx_budget|owe_valid_flood|owe_two_sources)
            printf "dot11.ids.owe_point_checks=2\n"
            printf "alerts.rate.owedhbadpoint.limit=100/min\n"
            printf "alerts.rate.owedhbadpoint.burst=100/sec\n" ;;
        owe_multi_flood_hi)
            printf "dot11.ids.owe_point_checks=100000\n" ;;
        *_owe_rl)
            printf "alerts.rate.oweassoccrash.limit=1/min\n"
            printf "alerts.rate.oweassoccrash.burst=10/sec\n"
            printf "alerts.rate.saeassocnomfp.limit=100/min\n"
            printf "alerts.rate.saeassocnomfp.burst=100/sec\n" ;;
    esac
}

fail=0
for sc in ${@:-$ORDER}; do
    want=$(expect "$sc")
    if [ "$want" = "unknown" ]; then
        echo "FAIL $sc: unknown scenario"; fail=1; continue
    fi

    # Frames keyed to different packet threads aren't ordered in a fast replay; these need an
    # earlier frame (a client seen first) handled before the one they check
    realtime=false
    case "$sc" in
        fouraddr_eapol_spoof|fouraddr_eapol_mlo|owe_two_sources) realtime=true ;;
        # 70 s of capture; one source and the request a second after the last beacon
        ssid_full_map_evicted) ;;
        # the AP's authentication frames, and a client seen with another BSSID first
        sae_open_login*|sae_login_*|ssid_*) realtime=true ;;
    esac

    mkdir -p "$WORK/$sc/home"
    python3 -I "$HERE/mtwifi_pcaps.py" "$sc" "$WORK/$sc" > /dev/null || { echo "FAIL $sc: no pcap"; fail=1; continue; }

    # A second capture source, for the scenarios the generator writes one for
    sources=("-c" "$WORK/$sc/$sc.pcap:type=pcapfile,realtime=$realtime")
    if [ -f "$WORK/$sc/$sc-b.pcap" ]; then
        sources+=("-c" "$WORK/$sc/$sc-b.pcap:type=pcapfile,realtime=$realtime")
    fi
    nsources=$(( ${#sources[@]} / 2 ))

    # Scenario lines first: the first copy of a key in an override file wins
    { extra "$sc"
      printf "httpd.bind_address=127.0.0.1\nhttpd.port=%s\nkismet.remote_capture.enabled=false\nlogging.enabled=false\nhttpd.username=mttest\nhttpd.password=mttest\nkismet.helpers.path=%s\n" \
        "$PORT" "$K"; } > "$WORK/$sc/override.conf"

    (cd "$K" && KISMET_LOCK_ORDER_ABORT=1 exec ./kismet -f "$K/conf/kismet.conf" --homedir "$WORK/$sc/home" \
        --confdir "$K/conf" --datadir "$K" --no-ncurses --override "$WORK/$sc/override.conf" \
        "${sources[@]}" > "$WORK/$sc/kismet.log" 2>&1 < /dev/null) &
    pid=$!

    done_reading=0
    for i in $(seq 1 240); do
        kill -0 $pid 2>/dev/null || break
        if [ "$(grep -c "end of pcapfile reached" "$WORK/$sc/kismet.log")" -ge "$nsources" ]; then
            done_reading=1
            break
        fi
        sleep 0.5
    done
    if [ $done_reading = 0 ] || ! kill -0 $pid 2>/dev/null || ! curl -s -o /dev/null "http://127.0.0.1:$PORT/"; then
        echo "FAIL $sc: Kismet did not start or read its source:"; tail -5 "$WORK/$sc/kismet.log"
        kill $pid 2>/dev/null; wait $pid 2>/dev/null; fail=1; continue
    fi
    sleep 2

    curl -s -u mttest:mttest -o "$WORK/$sc/alerts.json" http://127.0.0.1:$PORT/alerts/all_alerts.json
    curl -s -u mttest:mttest -o "$WORK/$sc/client.json" "http://127.0.0.1:$PORT/devices/by-mac/$CLIENT/devices.json"
    kill $pid; wait $pid 2>/dev/null

    got=$(python3 -I - "$WORK/$sc" "$AP" "$CLIENT" "$want" <<'EOF'
import json, re, sys
def load(p):
    with open(p, "rb") as f:
        return json.loads(f.read().decode("utf-8", "strict"),
                parse_constant=lambda c: (_ for _ in ()).throw(ValueError(c)))
d, ap, client, want = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4].split()
checked = ["NOCLIENTMFP", "EAPOLSTAINVALID", "MTWIFIACTIONLEN", "MTWIFIIELEN", "MTWIFIFRAG",
           "LONGSSID", "BADFIXLENIE", "RSNLOOP", "WPSASSOCBYPASS", "OWEASSOCCRASH",
           "UNPROTROBUSTACTION", "CLIENTREMOVAL", "SAEASSOCNOMFP", "FOURADDREAPOL", "UNPROTDATARSN",
           "RADARREPORT", "MULTIAKMASSOC", "OWEDHBADPOINT", "SAEOPENLOGIN", "ASSOCSSIDMISMATCH"]
# Headers raised for the client's frames to the AP
addressed = ("NOCLIENTMFP", "EAPOLSTAINVALID", "WPSASSOCBYPASS", "OWEASSOCCRASH",
             "UNPROTROBUSTACTION", "CLIENTREMOVAL", "SAEASSOCNOMFP", "FOURADDREAPOL", "UNPROTDATARSN",
             "RADARREPORT", "MULTIAKMASSOC", "OWEDHBADPOINT", "SAEOPENLOGIN", "ASSOCSSIDMISMATCH")
# Text every raise of the header carries
texts = {"NOCLIENTMFP": "does not support management frame protection",
         "BADFIXLENIE": "HT Operation", "MULTIAKMASSOC": "PiSKuit", "OWEDHBADPOINT": "PiSKuit",
         "SAEOPENLOGIN": "PiSKuit", "ASSOCSSIDMISMATCH": "PiSKuit"}
counts = {h: (0, 0, None) for h in checked}
tx_want = None
# The other address every checked alert names
other_want = None
# Text some alert must carry, with _ for spaces
musts = []
# A pattern whose group every checked alert's text matches with a different value, so no frame
# raises two of them
distinct = None
for w in want:
    k, v = w.split("=")
    if k == "tx":
        tx_want = int(v)
    elif k == "bssid":
        # the request went to another BSSID than AP
        ap = v
    elif k == "other":
        other_want = v
    elif k == "must":
        musts.append(v.replace("_", " "))
    elif k == "distinct":
        distinct = re.compile(v.replace("_", " "))
    elif k == "notext":
        # a header raised here by another path, with its own text
        texts[v] = ""
    else:
        n, _, sev = v.partition("/")
        lo, _, hi = n.partition("-")
        counts[k] = (int(lo), int(hi or lo), int(sev) if sev else None)
alerts = load(d + "/alerts.json")
bad = []
for h in checked:
    mine = [a for a in alerts if a["kismet.alert.header"] == h]
    lo, hi, sev = counts[h]
    if not lo <= len(mine) <= hi:
        bad.append("%s:%d" % (h, len(mine)))
    for a in mine:
        if sev is not None and a["kismet.alert.severity"] != sev:
            bad.append("%s-severity:%d" % (h, a["kismet.alert.severity"]))
        if texts.get(h, "SAEnguine") not in a["kismet.alert.text"]:
            bad.append("%s-text" % h)
        if h in addressed and \
                (a["kismet.alert.transmitter_mac"] != ap or a["kismet.alert.source_mac"] != client):
            bad.append("%s-addrs:%s,%s" % (h, a["kismet.alert.transmitter_mac"], a["kismet.alert.source_mac"]))
        if other_want is not None and a["kismet.alert.other_mac"] != other_want:
            bad.append("%s-other:%s" % (h, a["kismet.alert.other_mac"]))
for m in musts:
    if not any(m in a["kismet.alert.text"] for a in alerts if a["kismet.alert.header"] in checked):
        bad.append("text-missing:" + m.replace(" ", "_"))
if distinct is not None:
    seen = []
    for a in alerts:
        if a["kismet.alert.header"] not in checked:
            continue
        found = distinct.search(a["kismet.alert.text"])
        if found is None:
            bad.append("distinct-missing:" + a["kismet.alert.header"])
        else:
            seen.append(found.group(1))
    if len(seen) != len(set(seen)):
        bad.append("distinct-repeated:" + "/".join(sorted(seen)))
if tx_want is not None:
    devs = load(d + "/client.json")
    if len(devs) != 1:
        bad.append("devices:%d" % len(devs))
    elif devs[0]["dot11.device"]["dot11.device.max_tx_power"] != tx_want:
        bad.append("max_tx_power:%d" % devs[0]["dot11.device"]["dot11.device.max_tx_power"])
print("%d %s" % (len(alerts), ",".join(bad) or "-"))
EOF
)
    [ -n "$got" ] || got="- invalid-json-or-check-error"
    read -r na problems <<< "$got"
    if [ "$problems" = "-" ]; then
        echo "ok   $sc: $na alerts (${want:-none expected})"
    else
        echo "FAIL $sc: $na alerts, $problems; expected ${want:-none}"
        fail=1
    fi
done

exit $fail
