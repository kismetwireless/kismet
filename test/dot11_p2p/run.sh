#!/bin/bash
# Replay the RTLWIFIP2P test pcaps through a Kismet build and compare the alerts with the expected
# ones.  Each scenario runs in its own Kismet instance, since alerts are throttled by wall clock.
#
# Usage: test/dot11_p2p/run.sh [kismet build dir] [scenario...]
# Needs python3; uses port $P2P_TEST_PORT (2621 by default) on 127.0.0.1, and no remote capture
# port or log files, so it can run next to a Kismet server.

HERE=$(cd "$(dirname "$0")" && pwd)
K=$(cd "${1:-$HERE/../..}" && pwd); shift
PORT=${P2P_TEST_PORT:-2621}
WORK=$(mktemp -d) || { echo "mktemp failed"; exit 1; }
if [ -n "$KEEP" ]; then echo "work dir: $WORK"; else trap 'rm -rf "$WORK"' EXIT; fi

expect() {
    case "$1" in
        normal)   echo "" ;;            # NoA with 0-2 descriptors, long Device Info attributes
        noa3)     echo "RTLWIFIP2P" ;;  # NoA with 3 descriptors
        noamax)   echo "RTLWIFIP2P" ;;  # NoA with 17 descriptors
        noaend)   echo "" ;;            # NoA length claims 3 descriptors, frame ends: rtlwifi stops
        noacut)   echo "RTLWIFIP2P" ;;  # the same NoA cut at the IE end, more IEs after it
        noatrail) echo "RTLWIFIP2P" ;;  # 3 descriptors, then a truncated attribute
        noaodd)   echo "" ;;            # 30 byte NoA, rejected by rtlwifi
        crossa)   echo "RTLWIFIP2P" ;;  # EID 12 after the P2P IE read as a NoA
        crossb)   echo "RTLWIFIP2P" ;;  # last attribute runs into a NoA in the next IE
        crossc)   echo "RTLWIFIP2P" ;;  # 0x0101 length skips into a NoA in a later IE
        corrupt)  echo "RTLWIFIP2P" ;;  # NoA 3, then a truncated IE
        tim)      echo "RTLWIFIP2P" ;;  # benign beacon, then a NoA in the TIM body
        qbss)     echo "RTLWIFIP2P" ;;  # benign beacon, then a NoA in the QBSS body
        probereq) echo "RTLWIFIP2P" ;;  # probe request with NoA 3
    esac
}
ORDER="normal noa3 noamax noaend noacut noatrail noaodd crossa crossb crossc corrupt tim qbss probereq"

# GET a path as JSON; prints nothing when the server isn't answering
api() {
    python3 -I - "$PORT" "$1" "$2" <<'EOF'
import base64, json, sys, urllib.request
port, path, what = sys.argv[1:4]
req = urllib.request.Request("http://127.0.0.1:%s%s" % (port, path))
req.add_header("Authorization", "Basic " + base64.b64encode(b"p2ptest:p2ptest").decode())
try:
    data = json.loads(urllib.request.urlopen(req, timeout=5).read().decode("utf-8", "strict"))
except Exception:
    sys.exit(1)
if what == "packets":
    print(sum(s.get("kismet.datasource.num_packets", 0) for s in data))
else:
    print(" ".join(sorted({a["kismet.alert.header"] for a in data} & {"RTLWIFIP2P"})))
EOF
}

if python3 -I -c 'import socket, sys; socket.create_connection(("127.0.0.1", int(sys.argv[1])), 1)' "$PORT" 2> /dev/null; then
    echo "port $PORT is already in use; set P2P_TEST_PORT"; exit 1
fi

printf "httpd.bind_address=127.0.0.1\nhttpd.port=%s\nkismet.remote_capture.enabled=false\nlogging.enabled=false\nhttpd.username=p2ptest\nhttpd.password=p2ptest\nkismet.helpers.path=%s\n" \
    "$PORT" "$K" > "$WORK/override.conf"

fail=0
for sc in ${@:-$ORDER}; do
    mkdir -p "$WORK/$sc/home"
    frames=$(python3 -I "$HERE/p2p_pcaps.py" "$sc" "$WORK/$sc") || { echo "FAIL $sc: no pcap"; fail=1; continue; }

    (cd "$K" && exec ./kismet -f "$K/conf/kismet.conf" --homedir "$WORK/$sc/home" --confdir "$K/conf" \
        --datadir "$K" --no-ncurses --override "$WORK/override.conf" \
        -c "$WORK/$sc/$sc.pcap:type=pcapfile,realtime=false" > "$WORK/$sc/kismet.log" 2>&1) &
    pid=$!

    # every frame read, then a moment for the packet chain to finish
    done_=0
    for i in $(seq 1 30); do
        kill -0 $pid 2> /dev/null || break
        n=$(api /datasource/all_sources.json packets)
        [ -n "$n" ] && [ "$n" -ge "$frames" ] && { done_=1; break; }
        sleep 1
    done
    if [ $done_ = 0 ]; then
        echo "FAIL $sc: Kismet did not replay the pcap:"; tail -5 "$WORK/$sc/kismet.log"
        kill $pid 2> /dev/null; wait $pid 2> /dev/null; fail=1; continue
    fi
    sleep 2

    if got=$(api /alerts/all_alerts.json alerts); then
        want=$(expect "$sc")
        if [ "$got" = "$want" ]; then
            echo "ok   $sc: ${got:--}"
        else
            echo "FAIL $sc: got '${got}', expected '${want}'"; fail=1
        fi
    else
        echo "FAIL $sc: no alert list"; fail=1
    fi

    kill $pid 2> /dev/null; wait $pid 2> /dev/null
done

exit $fail
