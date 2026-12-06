#!/bin/bash
# Replay the DHCP name test captures (name_pcaps.py) through a Kismet build with DHCP naming on
# and then off, and check the device list over the REST API and in the kismetdb log
# (check_names.py), that a device rule on the new fields loads and matches, and that KML, GPX
# and WiGLE CSV made from the log parse strictly.  Takes about half a minute.
#
# Usage: test/dhcp_name/run.sh [kismet build dir] [results dir]
# Needs python3; uses port $DHCP_NAME_TEST_PORT (2671 by default) on 127.0.0.1 and refuses to
# start when something already listens there.  No remote capture port.

HERE=$(cd "$(dirname "$0")" && pwd)
K=$(cd "${1:-$HERE/../..}" && pwd)
PORT=${DHCP_NAME_TEST_PORT:-2671}
URL=http://127.0.0.1:$PORT
WORK=$(mktemp -d) || { echo "FAIL mktemp"; exit 1; }
if [ -n "$KEEP" ]; then echo "work dir: $WORK"; else trap 'rm -rf "$WORK"' EXIT; fi
OUT=${2:-$WORK/results}
mkdir -p "$OUT" || exit 1

for b in kismet kismet_cap_pcapfile log_tools/kismetdb_to_kml log_tools/kismetdb_to_gpx \
        log_tools/kismetdb_to_wiglecsv; do
    [ -x "$K/$b" ] || { echo "FAIL $K/$b not built"; exit 1; }
done

python3 -I "$HERE/name_pcaps.py" "$WORK/wire.pcap" "$WORK/wifi.pcap" "$WORK/wifi-late.pcap" \
    "$WORK/names.json" > /dev/null || exit 1

# get URL FILE: the raw body, for strict parsing
get() {
    python3 -I - "$1" "$2" <<'PY'
import base64, sys, urllib.request
auth = base64.b64encode(b"nametest:nametest").decode()
req = urllib.request.Request(sys.argv[1], headers={"Authorization": "Basic " + auth})
with urllib.request.urlopen(req, timeout=30) as r:
    open(sys.argv[2], "wb").write(r.read())
PY
}

listening() {
    python3 -I -c 'import socket, sys; s = socket.socket(); s.settimeout(1); sys.exit(0 if s.connect_ex(("127.0.0.1", int(sys.argv[1]))) == 0 else 1)' "$PORT"
}

fail=0
bad() { echo "FAIL $*"; fail=1; }

# run MODE: replay the captures with DHCP naming MODE (on or off), then check
run() {
    local mode=$1 d=$WORK/$1 onoff=true pid i n prev=-1 same=0 rc db
    [ "$mode" = off ] && onoff=false
    mkdir -p "$d/home" "$d/logs"
    # Each source reads its own copy, so the two runs' sources don't share a UUID
    cp "$WORK/wire.pcap" "$WORK/wifi.pcap" "$WORK/wifi-late.pcap" "$d/"
    {
        echo "wired.dhcp_names=$onoff"
        echo "dot11.dhcp_names=$onoff"
        echo 'device_rules.rule=dhcp-named { when kismet.device.base.name_source == "dhcp" tag "dhcp-named" }'
        echo "httpd.bind_address=127.0.0.1"
        echo "httpd.port=$PORT"
        echo "httpd.username=nametest"
        echo "httpd.password=nametest"
        echo "kismet.remote_capture.enabled=false"
        echo "logging.enabled=true"
        echo "logging.types=kismet"
        echo "logging.prefix=$d/logs/"
        echo "logging.title=names"
        echo "kismet.helpers.path=$K"
        # Open ocean, so the KML and GPX exports have devices to name
        echo "kismet.gps=virtual:lat=-30.0,lon=-25.0,alt=0"
        echo "kismet.source=$d/wire.pcap:name=wire,type=pcapfile"
        echo "kismet.source=$d/wifi.pcap:name=wifi,type=pcapfile"
        # Throttled, so its frames are handled after every frame of wifi.pcap (about 3 s)
        echo "kismet.source=$d/wifi-late.pcap:name=wifilate,type=pcapfile,pps=10"
    } > "$d/override.conf"

    if listening; then
        bad "$mode: something already listens on port $PORT"
        return
    fi

    (cd "$K" && KISMET_LOCK_ORDER_ABORT=1 exec ./kismet --homedir "$d/home" --confdir "$K/conf" --datadir "$K" \
        --no-ncurses --override "$d/override.conf" > "$d/kismet.out" 2>&1 < /dev/null) &
    pid=$!

    # Done once the device count holds for four polls, and the late capture has had time to play
    for i in $(seq 1 90); do
        sleep 1
        kill -0 $pid 2> /dev/null || break
        get "$URL/devices/views/all/devices.json" "$d/devices.json" 2> /dev/null || continue
        n=$(python3 -I -c 'import json, sys; print(len(json.load(open(sys.argv[1]))))' "$d/devices.json" 2> /dev/null)
        if [ -n "$n" ] && [ "$n" = "$prev" ] && [ "$n" -gt 0 ]; then same=$((same + 1)); else same=0; fi
        prev=${n:--1}
        [ $same -ge 4 ] && [ $i -ge 8 ] && break
    done

    if ! kill -0 $pid 2> /dev/null; then
        bad "$mode: Kismet exited early"
        tail -5 "$d/kismet.out"
        cp "$d/kismet.out" "$OUT/kismet-$mode.out"
        return
    fi

    # Rules run every second; read once more after they have
    sleep 3
    get "$URL/devices/views/all/devices.json" "$d/devices.json" || bad "$mode: device list"
    python3 -I "$HERE/check_names.py" "$WORK/names.json" $mode devices "$d/devices.json" || bad "$mode: REST names"
    python3 -I - "$d/devices.json" $mode <<'PY' || bad "$mode: device rule on name_source"
import json, sys
devs = json.load(open(sys.argv[1]))
named = [d for d in devs if "kismet.device.base.name_source" in d]
tagged = [d for d in devs if "dhcp-named" in json.dumps(d)]
print("rule %s: %d named from DHCP, %d tagged" % (sys.argv[2], len(named), len(tagged)))
sys.exit(1 if len(named) != len(tagged) or (sys.argv[2] == "on" and not named) else 0)
PY

    kill -TERM $pid
    for i in $(seq 1 30); do kill -0 $pid 2> /dev/null || break; sleep 1; done
    kill -0 $pid 2> /dev/null && { kill -KILL $pid; bad "$mode: Kismet did not stop"; }
    wait $pid
    rc=$?
    [ $rc = 0 ] || bad "$mode: Kismet exit $rc"
    # The pcapfile helpers report the closed pipe as FATAL when the server stops
    grep -v "Remote side closed read pipe" "$d/kismet.out" | \
        grep -E "FATAL|lock order|Uncaught|rule.*error|error.*rule" && bad "$mode: errors in the server output"
    cp "$d/kismet.out" "$OUT/kismet-$mode.out"
    cp "$d/devices.json" "$OUT/devices-$mode.json"

    db=$(ls "$d"/logs/*.kismet 2> /dev/null | head -1)
    [ -n "$db" ] || { bad "$mode: no kismetdb log"; return; }
    python3 -I "$HERE/check_names.py" "$WORK/names.json" $mode kismetdb "$db" || bad "$mode: kismetdb names"

    for t in kml gpx wiglecsv; do
        "$K/log_tools/kismetdb_to_$t" --in "$db" --out "$d/out.$t" --force > "$d/$t.log" 2>&1 || \
            { bad "$mode: kismetdb_to_$t"; tail -3 "$d/$t.log"; }
        cp "$d/$t.log" "$OUT/$mode-$t.log"
        [ -f "$d/out.$t" ] && cp "$d/out.$t" "$OUT/$mode.$t"
    done
    python3 -I "$HERE/check_exports.py" "$d" $mode || bad "$mode: KML, GPX or CSV output"
}

run on
run off

if [ $fail = 0 ]; then echo "PASS dhcp_name"; else echo "FAIL dhcp_name"; fi
exit $fail
