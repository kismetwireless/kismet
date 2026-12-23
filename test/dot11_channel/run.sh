#!/bin/bash
# Replay the channel test pcaps (chan_pcaps.py) through a Kismet build and check the channel and
# frequency of the device that moves: an AP without a DS Parameter Set, an AP seen only in from-DS
# data, an OCB station and a client follow their frequency; a channel the beacons name holds
# against the AP's own frames leaking onto a neighbouring channel (also when the first beacon is
# such a copy), and follows the beacons when they name a new one; an OCB station only named as the
# BSSID of someone else's frame keeps both; a client's channel follows the frequency its duplicate
# frames from a second source set ("dupe_move").  Each scenario runs in its
# own Kismet instance; every JSON reply is parsed as strict UTF-8.
#
# Usage: test/dot11_channel/run.sh [kismet build dir] [scenario...]
# Needs python3, curl and ss; uses port $CHANNEL_TEST_PORT (2686 by default) on 127.0.0.1, and no
# remote capture port or log files, so it can run next to a Kismet server.  Work files go under
# $TMPDIR; set KEEP=1 to keep them.

HERE=$(cd "$(dirname "$0")" && pwd)
K=$(cd "${1:-$HERE/../..}" && pwd) || exit 1
shift
PORT=${CHANNEL_TEST_PORT:-2686}
ORDER="ap_move ocb_move ds_leak ds_leak_first ds_move client_move named_ocb from_ds_move dupe_move"

for b in kismet kismet_cap_pcapfile; do
    [ -x "$K/$b" ] || { echo "FAIL $K/$b not built"; exit 1; }
done

if ss -ltn 2>/dev/null | grep -q "[:.]$PORT " || curl -s -o /dev/null "http://127.0.0.1:$PORT/"; then
    echo "port $PORT is already in use; set CHANNEL_TEST_PORT to a free port"
    exit 1
fi

WORK=$(mktemp -d "${TMPDIR:-/tmp}/channel-test.XXXXXX") || exit 1
if [ -n "$KEEP" ]; then echo "work dir: $WORK"; else trap 'rm -rf "$WORK"' EXIT; fi

# The device that moves, and its expected "channel frequency"
subject() {
    case "$1" in
        ap_move)        echo "02:00:00:00:49:01 40 5200000" ;;
        ocb_move)       echo "02:00:00:00:49:05 180 5900000" ;;
        ds_leak)        echo "02:00:00:00:49:02 1 2437000" ;;
        ds_leak_first)  echo "02:00:00:00:49:02 1 2437000" ;;
        from_ds_move)   echo "02:00:00:00:49:07 40 5200000" ;;
        dupe_move)      echo "06:00:00:00:49:09 6 2437000" ;;
        ds_move)        echo "02:00:00:00:49:02 6 2437000" ;;
        client_move)    echo "06:00:00:00:49:03 149 5745000" ;;
        named_ocb)      echo "02:00:00:00:49:05 180 5900000" ;;
    esac
}

fail=0
for sc in ${@:-$ORDER}; do
    read -r m want_chan want_freq <<< "$(subject "$sc")"
    [ -n "$m" ] || { echo "FAIL $sc: unknown scenario"; fail=1; continue; }

    d=$WORK/$sc
    mkdir -p "$d/home"
    python3 -I "$HERE/chan_pcaps.py" "$sc" "$d" > /dev/null || { echo "FAIL $sc: no pcap"; fail=1; continue; }

    printf "httpd.bind_address=127.0.0.1\nhttpd.port=%s\nhttpd.username=chantest\nhttpd.password=chantest\nkismet.remote_capture.enabled=false\nlogging.enabled=false\nkismet.helpers.path=%s\n" \
        "$PORT" "$K" > "$d/override.conf"

    # The second pcap is throttled so its frames follow every frame of the first
    src=()
    nsrc=0
    for f in "$d"/*.pcap; do
        opt="realtime=false"
        case "$f" in *-1.pcap) opt="pps=10" ;; esac
        src+=(-c "$f:type=pcapfile,$opt")
        nsrc=$((nsrc + 1))
    done

    (cd "$K" && KISMET_LOCK_ORDER_ABORT=1 exec ./kismet -f "$K/conf/kismet.conf" --homedir "$d/home" \
        --confdir "$K/conf" --datadir "$K" --no-ncurses --override "$d/override.conf" "${src[@]}" \
        > "$d/kismet.log" 2>&1 < /dev/null) &
    pid=$!

    done_reading=0
    for i in $(seq 1 240); do
        kill -0 $pid 2>/dev/null || break
        if [ "$(grep -c "end of pcapfile reached" "$d/kismet.log")" -ge $nsrc ]; then
            done_reading=1
            break
        fi
        sleep 0.5
    done
    if [ $done_reading = 0 ] || ! curl -s -o /dev/null "http://127.0.0.1:$PORT/"; then
        echo "FAIL $sc: Kismet did not start or read its sources:"; tail -5 "$d/kismet.log"
        kill $pid 2>/dev/null; wait $pid 2>/dev/null; fail=1; continue
    fi
    sleep 2

    curl -s -u chantest:chantest -o "$d/devices.json" \
        http://127.0.0.1:$PORT/devices/views/all/last-time/0/devices.json
    kill $pid
    for i in $(seq 1 60); do kill -0 $pid 2>/dev/null || break; sleep 0.5; done
    kill -0 $pid 2>/dev/null && { kill -KILL $pid; echo "FAIL $sc: Kismet did not stop"; fail=1; }
    wait $pid 2>/dev/null

    if grep -v "Remote side closed read pipe" "$d/kismet.log" | grep -E "FATAL|lock order|Uncaught"; then
        echo "FAIL $sc: errors in the server output"; fail=1; continue
    fi

    got=$(python3 -I - "$d/devices.json" "$m" <<'EOF'
import json, sys
def bad_const(c): raise ValueError("non-JSON constant " + c)
with open(sys.argv[1], "rb") as f:
    devs = json.loads(f.read().decode("utf-8", "strict"), parse_constant=bad_const)
d = [v for v in devs if v["kismet.device.base.macaddr"].upper() == sys.argv[2].upper()]
if len(d) != 1:
    print("devices:%d" % len(d))
    sys.exit()
freq = d[0]["kismet.device.base.frequency"]
print("%s %d" % (d[0]["kismet.device.base.channel"], int(freq)))
EOF
)
    [ -n "$got" ] || got="invalid-json"

    if [ "$got" = "$want_chan $want_freq" ]; then
        echo "ok   $sc: $got"
    else
        echo "FAIL $sc: got '$got', expected '$want_chan $want_freq' (channel, frequency of $m)"
        fail=1
    fi
done

exit $fail
