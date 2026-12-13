#!/bin/bash
# Replay the mtwifi test pcaps through a Kismet build and check the alerts each raises:
# NOCLIENTMFP and the client capabilities taken from (re)association requests, and the
# SAEnguine single-frame alerts.  Each scenario runs in its own Kismet instance; every JSON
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

# Expected alerts per scenario as HEADER=count or HEADER=count/severity; every checked header
# not listed must stay at 0.  tx=N checks the client's max_tx_power.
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
        assoc_other_ssid)   echo "tx=20" ;;                # only another SSID of the BSS has MFPC
        assoc_no_ssid)      echo "tx=20" ;;                # the same, request without an SSID element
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
        nbr_ssid_34_cat85)          echo "MTWIFIACTIONLEN=1/15" ;;
        nbr_ssid_32_cat85)          echo "" ;;
        wnm_zero_addr3)             echo "MTWIFIACTIONLEN=1/15" ;;
        vht_gid_wrong_dir)          echo "MTWIFIACTIONLEN=1/15" ;;
        vht_gid_ok)                 echo "" ;;
        protected_action_pn)        echo "" ;;     # protected bodies are never read

        rsn_counts_assoc)           echo "MTWIFIIELEN=1/15" ;;
        rsn_counts_auth)            echo "MTWIFIIELEN=1/15" ;;
        owe_dh_200)                 echo "MTWIFIIELEN=1/15" ;;
        owe_dh_ok)                  echo "" ;;
        owe_dh_cut)                 echo "" ;;
        fils_auth)                  echo "" ;;     # group and key fields, ciphertext after the session
        fils_assoc)                 echo "" ;;     # ciphertext after the FILS Session element
        sae_auth)                   echo "" ;;     # SAE commit/confirm and PASN aren't walked
        fils_session_first)         echo "MTWIFIIELEN=1/15" ;;  # a FILS Session element hides nothing

        htop_23)                    echo "BADFIXLENIE=1/15" ;;

        frag_7900)                  echo "MTWIFIFRAG=1/15" ;;
        frag_7800)                  echo "" ;;
        frag_protected_short)       echo "MTWIFIFRAG=1/15" ;;
        frag_protected_ok)          echo "" ;;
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
       rsn_counts_assoc rsn_counts_auth owe_dh_200 owe_dh_ok owe_dh_cut fils_auth fils_assoc sae_auth
       fils_session_first
       htop_23
       frag_7900 frag_7800 frag_protected_short frag_protected_ok"

extra() {
    [ -n "$GLOBAL_LOCK" ] && echo "dot11.global_device_lock=true"
}

fail=0
for sc in ${@:-$ORDER}; do
    want=$(expect "$sc")
    if [ "$want" = "unknown" ]; then
        echo "FAIL $sc: unknown scenario"; fail=1; continue
    fi

    mkdir -p "$WORK/$sc/home"
    python3 -I "$HERE/mtwifi_pcaps.py" "$sc" "$WORK/$sc" > /dev/null || { echo "FAIL $sc: no pcap"; fail=1; continue; }

    # Scenario lines first: the first copy of a key in an override file wins
    { extra "$sc"
      printf "httpd.bind_address=127.0.0.1\nhttpd.port=%s\nkismet.remote_capture.enabled=false\nlogging.enabled=false\nhttpd.username=mttest\nhttpd.password=mttest\nkismet.helpers.path=%s\n" \
        "$PORT" "$K"; } > "$WORK/$sc/override.conf"

    (cd "$K" && KISMET_LOCK_ORDER_ABORT=1 exec ./kismet -f "$K/conf/kismet.conf" --homedir "$WORK/$sc/home" \
        --confdir "$K/conf" --datadir "$K" --no-ncurses --override "$WORK/$sc/override.conf" \
        -c "$WORK/$sc/$sc.pcap:type=pcapfile,realtime=false" > "$WORK/$sc/kismet.log" 2>&1 < /dev/null) &
    pid=$!

    done_reading=0
    for i in $(seq 1 240); do
        kill -0 $pid 2>/dev/null || break
        if grep -q "end of pcapfile reached" "$WORK/$sc/kismet.log"; then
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
import json, sys
def load(p):
    with open(p, "rb") as f:
        return json.loads(f.read().decode("utf-8", "strict"),
                parse_constant=lambda c: (_ for _ in ()).throw(ValueError(c)))
d, ap, client, want = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4].split()
checked = ["NOCLIENTMFP", "EAPOLSTAINVALID", "MTWIFIACTIONLEN", "MTWIFIIELEN", "MTWIFIFRAG",
           "LONGSSID", "BADFIXLENIE", "RSNLOOP"]
# Text every raise of the header carries
texts = {"NOCLIENTMFP": "does not support management frame protection",
         "BADFIXLENIE": "HT Operation"}
counts = {h: (0, None) for h in checked}
tx_want = None
for w in want:
    k, v = w.split("=")
    if k == "tx":
        tx_want = int(v)
    else:
        n, _, sev = v.partition("/")
        counts[k] = (int(n), int(sev) if sev else None)
alerts = load(d + "/alerts.json")
bad = []
for h in checked:
    mine = [a for a in alerts if a["kismet.alert.header"] == h]
    n, sev = counts[h]
    if len(mine) != n:
        bad.append("%s:%d" % (h, len(mine)))
    for a in mine:
        if sev is not None and a["kismet.alert.severity"] != sev:
            bad.append("%s-severity:%d" % (h, a["kismet.alert.severity"]))
        if texts.get(h, "SAEnguine") not in a["kismet.alert.text"]:
            bad.append("%s-text" % h)
        if h in ("NOCLIENTMFP", "EAPOLSTAINVALID") and \
                (a["kismet.alert.transmitter_mac"] != ap or a["kismet.alert.source_mac"] != client):
            bad.append("%s-addrs:%s,%s" % (h, a["kismet.alert.transmitter_mac"], a["kismet.alert.source_mac"]))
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
