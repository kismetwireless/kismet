#!/bin/bash
# Replay the association request test pcaps through a Kismet build and check NOCLIENTMFP and
# the client capabilities taken from (re)association requests.  Each scenario runs in its own
# Kismet instance; every JSON reply is parsed as strict UTF-8.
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

# NOCLIENTMFP alerts and the client's max_tx_power expected per scenario
expect() {
    case "$1" in
        assoc_mfpc_bss)     echo "1 20" ;;  # client without MFP, BSS MFP capable
        reassoc_mfpc_bss)   echo "1 20" ;;  # the same as a reassociation request
        assoc_mfpr_bss)     echo "1 20" ;;  # BSS requires MFP
        hidden_probe_resp)  echo "1 20" ;;  # hidden BSS; its probe response for the name has MFPC
        hidden_beacon)      echo "1 20" ;;  # hidden BSS; only its beacons have MFPC
        assoc_nomfp_bss)    echo "0 20" ;;  # BSS without MFP
        reassoc_nomfp_bss)  echo "0 20" ;;
        assoc_client_mfpc)  echo "0 20" ;;  # client supports MFP
        assoc_unknown_bss)  echo "0 20" ;;  # nothing heard from the BSS
        assoc_other_ssid)   echo "0 20" ;;  # only another SSID of the BSS has MFPC
        assoc_no_ssid)      echo "0 20" ;;  # the same, request without an SSID element
        assoc_bad_ie)       echo "0 0" ;;   # IE dissection fails after the RSN element
    esac
}
ORDER="assoc_mfpc_bss reassoc_mfpc_bss assoc_mfpr_bss hidden_probe_resp hidden_beacon assoc_nomfp_bss
       reassoc_nomfp_bss assoc_client_mfpc assoc_unknown_bss assoc_other_ssid assoc_no_ssid assoc_bad_ie"

extra() {
    [ -n "$GLOBAL_LOCK" ] && echo "dot11.global_device_lock=true"
}

fail=0
for sc in ${@:-$ORDER}; do
    mkdir -p "$WORK/$sc/home"
    python3 -I "$HERE/mtwifi_pcaps.py" "$sc" "$WORK/$sc" > /dev/null || { echo "$sc: no pcap"; fail=1; continue; }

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

    read -r want_n want_tx <<< "$(expect "$sc")"
    got=$(python3 -I - "$WORK/$sc" "$want_n" "$want_tx" "$AP" "$CLIENT" <<'EOF'
import json, sys
def load(p):
    with open(p, "rb") as f:
        return json.loads(f.read().decode("utf-8", "strict"),
                parse_constant=lambda c: (_ for _ in ()).throw(ValueError(c)))
d, want_n, want_tx, ap, client = sys.argv[1:6]
alerts = [a for a in load(d + "/alerts.json") if a["kismet.alert.header"] == "NOCLIENTMFP"]
devs = load(d + "/client.json")
bad = []
if len(alerts) != int(want_n):
    bad.append("count:%d" % len(alerts))
for a in alerts:
    if a["kismet.alert.transmitter_mac"] != ap or a["kismet.alert.source_mac"] != client:
        bad.append("addrs:%s,%s" % (a["kismet.alert.transmitter_mac"], a["kismet.alert.source_mac"]))
    if "does not support management frame protection" not in a["kismet.alert.text"]:
        bad.append("text")
if len(devs) != 1:
    bad.append("devices:%d" % len(devs))
    tx = -1
else:
    tx = devs[0]["dot11.device"]["dot11.device.max_tx_power"]
if tx != int(want_tx):
    bad.append("max_tx_power:%d" % tx)
print("%d %s" % (len(alerts), ",".join(bad) or "-"))
EOF
)
    [ -n "$got" ] || got="- invalid-json-or-check-error"
    read -r na problems <<< "$got"
    if [ "$problems" = "-" ]; then
        echo "ok   $sc: $na alerts"
    else
        echo "FAIL $sc: $na alerts, $problems; expected $(expect "$sc")"
        fail=1
    fi
done

exit $fail
