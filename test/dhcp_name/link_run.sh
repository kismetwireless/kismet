#!/bin/bash
# Replay the linked-name test captures (link_pcaps.py) through a Kismet build: with
# entity.names.enabled on (polling the device list while the late captures play, and setting a user
# name on one client), off, and in a run where the Ethernet record expires.  Checks names, links
# and status over the REST API and in the kismetdb log (check_link_names.py), and that KML, GPX
# and WiGLE CSV from the log parse strictly.  Takes about two and a half minutes (the expiry run
# waits for the minute device-expiry timer).
#
# Usage: test/dhcp_name/link_run.sh [kismet build dir] [results dir] [on,off,expire]
# Needs python3; uses port $DHCP_LINK_TEST_PORT (2672 by default) on 127.0.0.1 and refuses to
# start when something already listens there.  No remote capture port.

HERE=$(cd "$(dirname "$0")" && pwd)
K=$(cd "${1:-$HERE/../..}" && pwd)
PORT=${DHCP_LINK_TEST_PORT:-2672}
URL=http://127.0.0.1:$PORT
MODES=${3:-on,off,expire}
WORK=$(mktemp -d) || { echo "FAIL mktemp"; exit 1; }
if [ -n "$KEEP" ]; then echo "work dir: $WORK"; else trap 'rm -rf "$WORK"' EXIT; fi
OUT=${2:-$WORK/results}
mkdir -p "$OUT" || exit 1

for b in kismet kismet_cap_pcapfile log_tools/kismetdb_to_kml log_tools/kismetdb_to_gpx \
        log_tools/kismetdb_to_wiglecsv; do
    [ -x "$K/$b" ] || { echo "FAIL $K/$b not built"; exit 1; }
done

mkdir -p "$WORK/pcaps" && python3 -I "$HERE/link_pcaps.py" "$WORK/pcaps" > /dev/null || exit 1
MAN=$WORK/pcaps/manifest.json

# api [GET path out | POST path json-body out]: the raw body, for strict parsing
api() {
    python3 -I - "$URL" "$@" <<'PY'
import base64, sys, urllib.parse, urllib.request
url, method, path = sys.argv[1], sys.argv[2], sys.argv[3]
auth = base64.b64encode(b"linktest:linktest").decode()
data = None
if method == "POST":
    data = urllib.parse.urlencode({"json": sys.argv[4]}).encode()
req = urllib.request.Request(url + path, data=data, headers={"Authorization": "Basic " + auth})
with urllib.request.urlopen(req, timeout=30) as r:
    open(sys.argv[-1], "wb").write(r.read())
PY
}

listening() {
    python3 -I -c 'import socket, sys; s = socket.socket(); s.settimeout(1); sys.exit(0 if s.connect_ex(("127.0.0.1", int(sys.argv[1]))) == 0 else 1)' "$PORT"
}

# Each poll's (name, source) per Wi-Fi MAC of the manifest, added to the history file; with
# a user name to set, sets it once the device exists and prints "set"
poll_record() {
    python3 -I - "$MAN" "$1" "$2" <<'PY'
import json, sys
man, devs_path, hist_path = sys.argv[1:4]
want = json.load(open(man))["expect"]
try:
    hist = json.load(open(hist_path))
except (OSError, ValueError):
    hist = {}
for d in json.load(open(devs_path)):
    m = d.get("kismet.device.base.macaddr", "").upper()
    if d.get("kismet.device.base.phyname") != "IEEE802.11" or m not in want:
        continue
    seen = (d.get("kismet.device.base.name", ""), d.get("kismet.device.base.name_source"))
    h = hist.setdefault(m, [])
    if list(seen) not in h:
        h.append(list(seen))
json.dump(hist, open(hist_path, "w"))
PY
}

# Device key of the Wi-Fi record with the manifest's user name, and the name, once it exists
user_target() {
    python3 -I - "$MAN" "$1" <<'PY'
import json, sys
want = json.load(open(sys.argv[1]))["expect"]
users = {m: e["user"] for m, e in want.items() if e["user"]}
for d in json.load(open(sys.argv[2])):
    m = d.get("kismet.device.base.macaddr", "").upper()
    if d.get("kismet.device.base.phyname") == "IEEE802.11" and m in users:
        print(d["kismet.device.base.key"], json.dumps({"username": users[m]}))
PY
}

fail=0
bad() { echo "FAIL $*"; fail=1; }

# run MODE: replay with entity.names.enabled on or off, or the expiry captures, then check
run() {
    local mode=$1 d=$WORK/$1 names=true pid i n prev=-1 same=0 rc db min=16 max=90 user_set=0 key body
    mkdir -p "$d/home" "$d/logs"
    [ "$mode" = off ] && names=false
    cp "$WORK"/pcaps/*.pcap "$d/"
    {
        echo "entity.names.enabled=$names"
        if [ "$mode" = expire ]; then
            # Devices with fewer than 10 packets expire at the first minute check
            echo "tracker.devices.timeout=1"
            echo "tracker.devices.timeout_packets=10"
        fi
        echo "httpd.bind_address=127.0.0.1"
        echo "httpd.port=$PORT"
        echo "httpd.username=linktest"
        echo "httpd.password=linktest"
        echo "kismet.remote_capture.enabled=false"
        echo "logging.enabled=true"
        echo "logging.types=kismet"
        echo "logging.prefix=$d/logs/"
        echo "logging.title=links"
        echo "kismet.helpers.path=$K"
        # Open ocean, so the KML and GPX exports have devices to name
        echo "kismet.gps=virtual:lat=-30.0,lon=-25.0,alt=0"
        if [ "$mode" = expire ]; then
            echo "kismet.source=$d/expire-wire.pcap:name=wire,type=pcapfile"
            echo "kismet.source=$d/expire-wifi.pcap:name=wifi,type=pcapfile"
        else
            echo "kismet.source=$d/wire.pcap:name=wire,type=pcapfile"
            echo "kismet.source=$d/wifi.pcap:name=wifi,type=pcapfile"
            # Throttled behind filler frames, so their frames come after the names are inherited
            echo "kismet.source=$d/wire-late.pcap:name=wirelate,type=pcapfile,pps=10"
            echo "kismet.source=$d/wifi-late.pcap:name=wifilate,type=pcapfile,pps=10"
        fi
    } > "$d/override.conf"

    if listening; then
        bad "$mode: something already listens on port $PORT"
        return
    fi

    (cd "$K" && KISMET_LOCK_ORDER_ABORT=1 exec ./kismet --homedir "$d/home" --confdir "$K/conf" --datadir "$K" \
        --no-ncurses --override "$d/override.conf" > "$d/kismet.out" 2>&1 < /dev/null) &
    pid=$!

    [ "$mode" = expire ] && { min=0; max=130; }
    echo '{}' > "$d/history.json"

    for i in $(seq 1 $max); do
        sleep 1
        kill -0 $pid 2> /dev/null || break
        api GET /devices/views/all/devices.json "$d/devices.json" 2> /dev/null || continue
        if [ "$mode" = expire ]; then
            # Done once the Ethernet record is gone and a linking pass has run since
            python3 -I - "$MAN" "$d/devices.json" <<'PY' && { sleep 3; break; }
import json, sys
m = json.load(open(sys.argv[1]))["expire"]["wifi"]
devs = json.load(open(sys.argv[2]))
sys.exit(1 if not devs or any(d.get("kismet.device.base.macaddr", "").upper() == m and
    d.get("kismet.device.base.phyname") == "IEEE802.3" for d in devs) else 0)
PY
            continue
        fi
        poll_record "$d/devices.json" "$d/history.json" || bad "$mode: poll"
        if [ $user_set = 0 ]; then
            read -r key body < <(user_target "$d/devices.json")
            if [ -n "$key" ]; then
                api POST "/devices/by-key/$key/set_name.cmd" "$body" "$d/set_name.out" || bad "$mode: set_name"
                user_set=1
            fi
        fi
        n=$(python3 -I -c 'import json, sys; print(len(json.load(open(sys.argv[1]))))' "$d/devices.json" 2> /dev/null)
        if [ -n "$n" ] && [ "$n" = "$prev" ] && [ "$n" -gt 0 ]; then same=$((same + 1)); else same=0; fi
        prev=${n:--1}
        [ $same -ge 4 ] && [ $i -ge $min ] && break
    done

    if ! kill -0 $pid 2> /dev/null; then
        bad "$mode: Kismet exited early"
        tail -5 "$d/kismet.out"
        cp "$d/kismet.out" "$OUT/kismet-$mode.out"
        return
    fi
    [ "$mode" != expire ] && [ $user_set = 0 ] && bad "$mode: no device to set a user name on"

    # A linking pass after the last change
    sleep 3
    api GET /devices/views/all/devices.json "$d/devices.json" || bad "$mode: device list"
    api GET "/entities/edges.json?length=1000" "$d/edges.json" || bad "$mode: edges"
    api GET /entities/status.json "$d/status.json" || bad "$mode: status"
    if [ "$mode" = expire ]; then
        python3 -I "$HERE/check_link_names.py" "$MAN" expire "$d/devices.json" "$d/edges.json" "$d/status.json" || \
            bad "$mode: REST"
    else
        poll_record "$d/devices.json" "$d/history.json"
        python3 -I "$HERE/check_link_names.py" "$MAN" $mode "$d/devices.json" "$d/edges.json" "$d/status.json" \
            "$d/history.json" || bad "$mode: REST"
    fi

    kill -TERM $pid
    for i in $(seq 1 30); do kill -0 $pid 2> /dev/null || break; sleep 1; done
    kill -0 $pid 2> /dev/null && { kill -KILL $pid; bad "$mode: Kismet did not stop"; }
    wait $pid
    rc=$?
    [ $rc = 0 ] || bad "$mode: Kismet exit $rc"
    # The pcapfile helpers report the closed pipe as FATAL when the server stops
    grep -v "Remote side closed read pipe" "$d/kismet.out" | \
        grep -E "FATAL|lock order|Uncaught|Entity linking pass failed" && bad "$mode: errors in the server output"
    for f in kismet.out devices.json edges.json status.json history.json; do
        [ -f "$d/$f" ] && cp "$d/$f" "$OUT/$mode-$f"
    done

    [ "$mode" = expire ] && return

    db=$(ls "$d"/logs/*.kismet 2> /dev/null | head -1)
    [ -n "$db" ] || { bad "$mode: no kismetdb log"; return; }
    python3 -I "$HERE/check_link_names.py" "$MAN" $mode kismetdb "$db" || bad "$mode: kismetdb names"

    for t in kml gpx wiglecsv; do
        "$K/log_tools/kismetdb_to_$t" --in "$db" --out "$d/out.$t" --force > "$d/$t.log" 2>&1 || \
            { bad "$mode: kismetdb_to_$t"; tail -3 "$d/$t.log"; }
        cp "$d/$t.log" "$OUT/$mode-$t.log"
        [ -f "$d/out.$t" ] && cp "$d/out.$t" "$OUT/$mode.$t"
    done
    python3 -I "$HERE/check_exports.py" "$d" $mode || bad "$mode: KML, GPX or CSV output"
}

for m in ${MODES//,/ }; do
    case $m in
        on|off|expire) run $m ;;
        *) bad "unknown mode $m" ;;
    esac
done

if [ $fail = 0 ]; then echo "PASS dhcp_link_names"; else echo "FAIL dhcp_link_names"; fi
exit $fail
