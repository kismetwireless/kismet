#!/bin/bash
# Replay the directed beacon test pcaps through a Kismet build and check the DOT11DIRECTEDBEACON
# alerts against the expected ones.  Each scenario runs in its own Kismet instance; every JSON
# reply is parsed as strict UTF-8.
#
# Usage: test/dot11_directed_beacon/run.sh [kismet build dir] [scenario...]
# Needs python3, curl and ss; uses port $DIRECTED_TEST_PORT (2616 by default) on 127.0.0.1, and
# no remote capture port or log files, so it can run next to a Kismet server.  GLOBAL_LOCK=1
# runs with dot11.global_device_lock=true.  Work files go under $TMPDIR; set KEEP=1 to keep them.

HERE=$(cd "$(dirname "$0")" && pwd)
K=$(cd "${1:-$HERE/../..}" && pwd) || exit 1
shift
PORT=${DIRECTED_TEST_PORT:-2616}

port_busy() {
    ss -ltn 2>/dev/null | grep -q "[:.]$PORT " || curl -s -o /dev/null "http://127.0.0.1:$PORT/"
}

if port_busy; then
    echo "port $PORT is already in use; set DIRECTED_TEST_PORT to a free port"
    exit 1
fi

WORK=$(mktemp -d "${TMPDIR:-/tmp}/directed-test.XXXXXX") || exit 1
if [ -n "$KEEP" ]; then echo "work dir: $WORK"; else trap 'rm -rf "$WORK"' EXIT; fi

AP=02:00:00:00:44:01
AP2=02:00:00:00:44:02
AP3=02:00:00:00:44:03

# DOT11DIRECTEDBEACON alerts expected per scenario: a count, or "flood" (1 to the 5/min limit)
expect() {
    case "$1" in
        beaconresp_fcs)     echo 1 ;;   # unicast beacons for the probed names, FCS checked
        beaconresp_nofcs)   echo 1 ;;   # the same without an FCS
        same_ssid)          echo 1 ;;   # only the SSID it broadcasts too
        single)             echo 0 ;;   # one directed beacon, under dot11.directed_beacon.min
        single_min1)        echo 1 ;;   # the same with dot11.directed_beacon.min=1
        single_retry)       echo 0 ;;   # one directed beacon and its retransmission
        badfcs)             echo 0 ;;   # wrong FCS
        badflag)            echo 0 ;;   # radiotap bad FCS flag
        corrupt)            echo 0 ;;   # broadcast beacons with addr1 bits lost, no FCS
        multicast)          echo 0 ;;   # group addressed and all-zero addr1
        ignored)            echo 0 ;;   # dot11.directed_beacon.ignore_bssids, exact and masked
        mbssid)             echo 1 ;;   # MBSSID transmitter; the hosted BSSs don't alert
        dupes)              echo 0 ;;   # one directed beacon heard by two sources
        ratelimit)          echo 3 ;;   # three suspects at once, burst limited alerts raised later
        flood)              echo flood ;;
    esac
}
ORDER="beaconresp_fcs beaconresp_nofcs same_ssid single single_min1 single_retry badfcs badflag
       corrupt multicast ignored mbssid dupes ratelimit flood"

# BSSIDs the alerts must name
bssids() {
    case "$1" in
        ratelimit)  echo "$AP $AP2 $AP3" ;;
        flood)      echo "-" ;;
        *)          [ "$(expect "$1")" = 0 ] && echo "" || echo "$AP" ;;
    esac
}

# DOT11KARMA alerts expected, where it matters
karma() {
    case "$1" in
        same_ssid)  echo 0 ;;
        *)          echo - ;;
    esac
}

extra() {
    case "$1" in
        single_min1)    echo "dot11.directed_beacon.min=1" ;;
        ignored)        printf "dot11.directed_beacon.ignore_bssids=%s\ndot11.directed_beacon.ignore_bssids=%s\n" \
                            "$AP" "02:00:00:00:44:02/FF:FF:FF:FF:FF:FE" ;;
    esac
    [ -n "$GLOBAL_LOCK" ] && echo "dot11.global_device_lock=true"
}

# ratelimit is read slowly enough for the burst limit to let later alerts through (pps only
# applies without realtime)
srcopt() {
    case "$1" in
        ratelimit)  echo "pps=10" ;;
        *)          echo "realtime=false" ;;
    esac
}

fail=0
for sc in ${@:-$ORDER}; do
    mkdir -p "$WORK/$sc/home"
    python3 -I "$HERE/directed_pcaps.py" "$sc" "$WORK/$sc" > /dev/null || { echo "$sc: no pcap"; fail=1; continue; }

    # Scenario lines first: the first copy of a key in an override file wins
    { extra "$sc"
      printf "httpd.bind_address=127.0.0.1\nhttpd.port=%s\nkismet.remote_capture.enabled=false\nlogging.enabled=false\nhttpd.username=dbtest\nhttpd.password=dbtest\nkismet.helpers.path=%s\n" \
        "$PORT" "$K"; } > "$WORK/$sc/override.conf"

    src=()
    npcap=0
    for f in "$WORK/$sc"/*.pcap; do
        src+=(-c "$f:type=pcapfile,$(srcopt "$sc")")
        npcap=$((npcap + 1))
    done

    (cd "$K" && KISMET_LOCK_ORDER_ABORT=1 exec ./kismet -f "$K/conf/kismet.conf" --homedir "$WORK/$sc/home" \
        --confdir "$K/conf" --datadir "$K" --no-ncurses --override "$WORK/$sc/override.conf" "${src[@]}" \
        > "$WORK/$sc/kismet.log" 2>&1 < /dev/null) &
    pid=$!

    done_reading=0
    for i in $(seq 1 240); do
        kill -0 $pid 2>/dev/null || break
        if [ "$(grep -c "end of pcapfile reached" "$WORK/$sc/kismet.log")" -ge $npcap ]; then
            done_reading=1
            break
        fi
        sleep 0.5
    done
    if [ $done_reading = 0 ] || ! kill -0 $pid 2>/dev/null || ! curl -s -o /dev/null "http://127.0.0.1:$PORT/"; then
        echo "FAIL $sc: Kismet did not start or read its sources:"; tail -5 "$WORK/$sc/kismet.log"
        kill $pid 2>/dev/null; wait $pid 2>/dev/null; fail=1; continue
    fi
    sleep 2

    # The subshell execs kismet, so $pid is the server
    rss=$(awk '/^VmRSS/ {print $2}' /proc/$pid/status 2>/dev/null)
    curl -s -u dbtest:dbtest -o "$WORK/$sc/alerts.json" http://127.0.0.1:$PORT/alerts/all_alerts.json
    curl -s -u dbtest:dbtest -o "$WORK/$sc/status.json" http://127.0.0.1:$PORT/system/status.json
    kill $pid; wait $pid 2>/dev/null

    got=$(python3 -I - "$WORK/$sc" "$(expect "$sc")" "$(bssids "$sc")" "$(karma "$sc")" <<'EOF'
import json, sys
def load(p):
    with open(p, "rb") as f:
        return json.loads(f.read().decode("utf-8", "strict"),
                parse_constant=lambda c: (_ for _ in ()).throw(ValueError(c)))
d, want, want_bssids, want_karma = sys.argv[1:5]
all_alerts = load(d + "/alerts.json")
load(d + "/status.json")
alerts = [a for a in all_alerts if a["kismet.alert.header"] == "DOT11DIRECTEDBEACON"]
bad = []
n = len(alerts)
if want == "flood":
    if not 1 <= n <= 5:
        bad.append("count:%d" % n)
elif n != int(want):
    bad.append("count:%d" % n)
if want_bssids != "-":
    got_b = sorted(a["kismet.alert.transmitter_mac"] for a in alerts)
    if got_b != sorted(want_bssids.split()):
        bad.append("bssids:" + ",".join(got_b))
for a in alerts:
    if not a["kismet.alert.dest_mac"].startswith("06:00:00:00:10:"):
        bad.append("dest:" + a["kismet.alert.dest_mac"])
    if a["kismet.alert.channel"] != "6":
        bad.append("channel:" + a["kismet.alert.channel"])
    if a["kismet.alert.class"] != "SPOOF" or "beacons addressed to a single station" not in a["kismet.alert.text"]:
        bad.append("text")
if want_karma != "-":
    nk = len([a for a in all_alerts if a["kismet.alert.header"] == "DOT11KARMA"])
    if nk != int(want_karma):
        bad.append("karma:%d" % nk)
print("%d %s" % (n, ",".join(bad) or "-"))
EOF
)
    [ -n "$got" ] || got="invalid-json -"
    read -r na problems <<< "$got"
    if [ "$problems" = "-" ]; then
        echo "ok   $sc: $na alerts${rss:+, RSS ${rss} kB}"
    else
        echo "FAIL $sc: $na alerts, $problems; expected $(expect "$sc")"
        fail=1
    fi
done

exit $fail
