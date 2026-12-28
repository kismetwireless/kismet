#!/bin/bash
# Replay the ad-hoc conflict test pcaps through a Kismet build and check the ADHOCCONFLICT
# alerts against the expected ones.  Each scenario runs in its own Kismet instance, with the
# alert rate limits raised so a repeated alert would show; every JSON reply is parsed as strict
# UTF-8.
#
# Usage: test/dot11_adhoc_conflict/run.sh [kismet build dir] [scenario...]
# Needs python3, curl and ss; uses port $ADHOC_TEST_PORT (2617 by default) on 127.0.0.1, and no
# remote capture port or log files, so it can run next to a Kismet server.  Work files go under
# $TMPDIR; set KEEP=1 to keep them.

HERE=$(cd "$(dirname "$0")" && pwd)
K=$(cd "${1:-$HERE/../..}" && pwd) || exit 1
shift
PORT=${ADHOC_TEST_PORT:-2617}

port_busy() {
    ss -ltn 2>/dev/null | grep -q "[:.]$PORT " || curl -s -o /dev/null "http://127.0.0.1:$PORT/"
}

if port_busy; then
    echo "port $PORT is already in use; set ADHOC_TEST_PORT to a free port"
    exit 1
fi

WORK=$(mktemp -d "${TMPDIR:-/tmp}/adhoc-test.XXXXXX") || exit 1
if [ -n "$KEEP" ]; then echo "work dir: $WORK"; else trap 'rm -rf "$WORK"' EXIT; fi

BSS=02:00:00:00:55:01

# ADHOCCONFLICT alerts expected per scenario, in order
expect() {
    case "$1" in
        ibss_then_ap)           echo "adhoc_to_ap" ;;  # IBSS BSSID now sends from-DS data
        ap_then_ibss)           echo "ap_to_adhoc" ;;  # beaconing AP now in IBSS beacons
        flip)                   echo "adhoc_to_ap,ap_to_adhoc,adhoc_to_ap" ;;
        flip_twice)             echo "ap_to_adhoc,adhoc_to_ap" ;;
        probe_ap_then_ibss)     echo "ap_to_adhoc" ;;  # AP known from probe responses
        ibss_then_ess_beacon)   echo "adhoc_to_ap" ;;  # IBSS BSSID now beacons as an AP
        assoc_ibss_bit)         echo "-" ;;  # IBSS bit in (re)association frames
        member_then_ap)         echo "-" ;;  # IBSS member station runs an AP
        plain_ap)               echo "-" ;;
        plain_ibss)             echo "-" ;;
        forged_ibss_then_ap)    echo "ap_to_adhoc,adhoc_to_ap" ;;
        ap_then_forged_ibss)    echo "ap_to_adhoc" ;;
        ibss_assoc_on_ap)       echo "-" ;;
        spoofed_source_ibss)    echo "-" ;;  # the IBSS beacon names another BSSID
        ibss_ocb_wds_then_ap)   echo "ap_to_adhoc,adhoc_to_ap" ;;
        forged_data_then_ap)    echo "-" ;;  # data frames advertise no role
        forged_data_dest_then_ap) echo "-" ;;
        ibss_wds_rx_then_ap)    echo "ap_to_adhoc,adhoc_to_ap" ;;
    esac
}

# The BSSID's type at the end, as the role it last advertised: type:peer bit (* either)
# [:exact basic_type_set]
expect_type() {
    case "$1" in
        ibss_then_ap)           echo "Wi-Fi AP:*" ;;  # from-DS data; only ESS beacons undo the peer bit
        ap_then_ibss|probe_ap_then_ibss|member_then_ap|plain_ibss|ap_then_forged_ibss)
                                echo "Wi-Fi Ad-Hoc:1" ;;
        ibss_ocb_wds_then_ap|ibss_wds_rx_then_ap)
                                echo "Wi-Fi WDS AP:1" ;;
        forged_data_then_ap|forged_data_dest_then_ap|forged_ibss_then_ap)
                                echo "Wi-Fi AP:0:1" ;;
        *)                      echo "Wi-Fi AP:0" ;;
    esac
}
ORDER="ibss_then_ap ap_then_ibss flip flip_twice probe_ap_then_ibss ibss_then_ess_beacon assoc_ibss_bit
       member_then_ap plain_ap plain_ibss forged_ibss_then_ap ap_then_forged_ibss ibss_assoc_on_ap
       spoofed_source_ibss ibss_ocb_wds_then_ap forged_data_then_ap forged_data_dest_then_ap
       ibss_wds_rx_then_ap"

fail=0
for sc in ${@:-$ORDER}; do
    mkdir -p "$WORK/$sc/home"
    python3 -I "$HERE/adhoc_pcaps.py" "$sc" "$WORK/$sc" > /dev/null || { echo "$sc: no pcap"; fail=1; continue; }

    # Scenario lines first: the first copy of a key in an override file wins
    printf "alerts.rate.adhocconflict.limit=1000/min\nalerts.rate.adhocconflict.burst=100/sec\nhttpd.bind_address=127.0.0.1\nhttpd.port=%s\nkismet.remote_capture.enabled=false\nlogging.enabled=false\nhttpd.username=adtest\nhttpd.password=adtest\nkismet.helpers.path=%s\n" \
        "$PORT" "$K" > "$WORK/$sc/override.conf"

    # Real time: frames for different addresses go to different packet threads, and the role
    # checks need the capture's order
    (cd "$K" && KISMET_LOCK_ORDER_ABORT=1 exec ./kismet -f "$K/conf/kismet.conf" --homedir "$WORK/$sc/home" \
        --confdir "$K/conf" --datadir "$K" --no-ncurses --override "$WORK/$sc/override.conf" \
        -c "$WORK/$sc/$sc.pcap:type=pcapfile,realtime=true" \
        > "$WORK/$sc/kismet.log" 2>&1 < /dev/null) &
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

    curl -s -u adtest:adtest -o "$WORK/$sc/alerts.json" http://127.0.0.1:$PORT/alerts/all_alerts.json
    curl -s -u adtest:adtest -o "$WORK/$sc/defs.json" http://127.0.0.1:$PORT/alerts/definitions.json
    curl -s -u adtest:adtest -o "$WORK/$sc/devices.json" \
        "http://127.0.0.1:$PORT/devices/by-mac/$BSS/devices.json"
    kill $pid; wait $pid 2>/dev/null

    want=$(expect "$sc")
    want_type=$(expect_type "$sc")
    got=$(python3 -I - "$WORK/$sc" "$want" "$BSS" "$want_type" <<'EOF'
import json, sys
def load(p):
    with open(p, "rb") as f:
        return json.loads(f.read().decode("utf-8", "strict"),
                parse_constant=lambda c: (_ for _ in ()).throw(ValueError(c)))
d, want, bss, want_type = sys.argv[1:5]
want = [] if want == "-" else want.split(",")
texts = {
    "adhoc_to_ap": "switched from ad-hoc to access point",
    "ap_to_adhoc": "switched from access point to ad-hoc",
}
alerts = [a for a in load(d + "/alerts.json") if a["kismet.alert.header"] == "ADHOCCONFLICT"]
alerts.sort(key=lambda a: a["kismet.alert.packet_timestamp"])
bad = []
defs = [x for x in load(d + "/defs.json") if x["kismet.alert.definition.header"] == "ADHOCCONFLICT"]
if len(defs) != 1 or defs[0]["kismet.alert.definition.severity"] != 15 or \
        defs[0]["kismet.alert.definition.limit_rate"] != 1000:
    bad.append("definition")
devs = load(d + "/devices.json")
if len(devs) != 1:
    bad.append("bssid-device")
else:
    wt, wp, *wb = want_type.split(":")
    t = devs[0]["kismet.device.base.type"]
    basic = devs[0]["kismet.device.base.basic_type_set"]
    peer = 1 if basic & 8 else 0
    if t != wt or (wp != "*" and peer != int(wp)) or (wb and basic != int(wb[0])):
        bad.append("type:%s:%d:%d" % (t.replace(" ", "_"), peer, basic))
n = len(alerts)
if n != len(want):
    bad.append("count:%d" % n)
for a, w in zip(alerts, want):
    if a["kismet.alert.transmitter_mac"] != bss.upper() or a["kismet.alert.class"] != "SPOOF":
        bad.append("fields")
    t = a["kismet.alert.text"]
    if texts[w] not in t or bss.upper() not in t.upper() or "evil twin" not in t:
        bad.append("text")
print("%d %s" % (n, ",".join(bad) or "-"))
EOF
)
    [ -n "$got" ] || got="invalid-json -"
    read -r na problems <<< "$got"
    if [ "$problems" = "-" ]; then
        echo "ok   $sc: $na alerts"
    else
        echo "FAIL $sc: $na alerts, $problems; expected $want"
        fail=1
    fi
done

exit $fail
