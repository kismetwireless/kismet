#!/bin/bash
# Replay the DHCP name test captures (name_pcaps.py), set and clear user names over the REST
# API (check_username.py first), then restart Kismet with the same home dir, replay again and
# check the names restored from devicetracker.db3 (check_username.py restore).  A cleared user
# name must show the device's own or DHCP name again, else its MAC.  Takes about half a minute.
#
# Usage: test/dhcp_name/username_run.sh [kismet build dir] [results dir]
# Needs python3; uses port $USERNAME_TEST_PORT (2673 by default) on 127.0.0.1 and refuses to
# start when something already listens there.  No remote capture port.

HERE=$(cd "$(dirname "$0")" && pwd)
K=$(cd "${1:-$HERE/../..}" && pwd)
PORT=${USERNAME_TEST_PORT:-2673}
URL=http://127.0.0.1:$PORT
WORK=$(mktemp -d) || { echo "FAIL mktemp"; exit 1; }
if [ -n "$KEEP" ]; then echo "work dir: $WORK"; else trap 'rm -rf "$WORK"' EXIT; fi
OUT=${2:-$WORK/results}
mkdir -p "$OUT" "$WORK/home" || exit 1

for b in kismet kismet_cap_pcapfile; do
    [ -x "$K/$b" ] || { echo "FAIL $K/$b not built"; exit 1; }
done

python3 -I "$HERE/name_pcaps.py" "$WORK/wire.pcap" "$WORK/wifi.pcap" "$WORK/wifi-late.pcap" \
    "$WORK/names.json" > /dev/null || exit 1

count() {
    python3 -I - "$URL" <<'PY'
import base64, json, sys, urllib.request
auth = base64.b64encode(b"usertest:usertest").decode()
req = urllib.request.Request(sys.argv[1] + "/devices/views/all/devices.json",
    headers={"Authorization": "Basic " + auth})
with urllib.request.urlopen(req, timeout=30) as r:
    print(len(json.loads(r.read().decode("utf-8", "strict"))))
PY
}

listening() {
    python3 -I -c 'import socket, sys; s = socket.socket(); s.settimeout(1); sys.exit(0 if s.connect_ex(("127.0.0.1", int(sys.argv[1]))) == 0 else 1)' "$PORT"
}

fail=0
bad() { echo "FAIL $*"; fail=1; }

# run MODE: start Kismet on the shared home dir, replay, run check_username.py MODE, stop
run() {
    local mode=$1 d=$WORK/$1 pid i n prev=-1 same=0 rc
    mkdir -p "$d"
    # Fresh copies per run, so the restarted server's sources don't read used files
    cp "$WORK/wire.pcap" "$WORK/wifi.pcap" "$WORK/wifi-late.pcap" "$d/"
    {
        echo "wired.dhcp_names=true"
        echo "dot11.dhcp_names=true"
        echo "httpd.bind_address=127.0.0.1"
        echo "httpd.port=$PORT"
        echo "httpd.username=usertest"
        echo "httpd.password=usertest"
        echo "kismet.remote_capture.enabled=false"
        echo "logging.enabled=false"
        echo "kismet.helpers.path=$K"
        echo "kismet.source=$d/wire.pcap:name=wire,type=pcapfile"
        echo "kismet.source=$d/wifi.pcap:name=wifi,type=pcapfile"
        echo "kismet.source=$d/wifi-late.pcap:name=wifilate,type=pcapfile,pps=10"
    } > "$d/override.conf"

    if listening; then
        bad "$mode: something already listens on port $PORT"
        return
    fi

    (cd "$K" && KISMET_LOCK_ORDER_ABORT=1 exec ./kismet --homedir "$WORK/home" --confdir "$K/conf" --datadir "$K" \
        --no-ncurses --override "$d/override.conf" > "$d/kismet.out" 2>&1 < /dev/null) &
    pid=$!

    # Done once the device count holds for four polls, and the late capture has had time to play
    for i in $(seq 1 90); do
        sleep 1
        kill -0 $pid 2> /dev/null || break
        n=$(count 2> /dev/null) || continue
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

    python3 -I "$HERE/check_username.py" "$URL" usertest:usertest $mode "$WORK/state.json" | tee "$OUT/check-$mode.txt"
    [ "${PIPESTATUS[0]}" = 0 ] || bad "$mode: user names"

    kill -TERM $pid
    for i in $(seq 1 30); do kill -0 $pid 2> /dev/null || break; sleep 1; done
    kill -0 $pid 2> /dev/null && { kill -KILL $pid; bad "$mode: Kismet did not stop"; }
    wait $pid
    rc=$?
    [ $rc = 0 ] || bad "$mode: Kismet exit $rc"
    # The pcapfile helpers report the closed pipe as FATAL when the server stops
    grep -v "Remote side closed read pipe" "$d/kismet.out" | \
        grep -E "FATAL|lock order|Uncaught" && bad "$mode: errors in the server output"
    cp "$d/kismet.out" "$OUT/kismet-$mode.out"
}

run first
[ -f "$WORK/state.json" ] && run restore

if [ $fail = 0 ]; then echo "PASS dhcp_username"; else echo "FAIL dhcp_username"; fi
exit $fail
