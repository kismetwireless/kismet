#!/bin/bash
# The SSID view endpoint: "check" reads a capture of 3000 SSIDs and then checks the time, search
# and regex filters, the sort (device counts current on the first request), paging, the detail
# endpoint and last_time validation; "poll" hits the endpoint with a regex and time filter while
# the capture is still being read, for TSan and lock-order runs.  Every reply is parsed as
# strict UTF-8 JSON.
#
# Usage: test/dot11_ssid_endpoint/run.sh [kismet build dir] [scenario...]
# Needs python3, curl and ss; uses port $SSID_TEST_PORT (2753 by default) on 127.0.0.1, and no
# remote capture port or log files, so it can run next to a Kismet server.  Work files go under
# $TMPDIR; set KEEP=1 to keep them.

HERE=$(cd "$(dirname "$0")" && pwd)
K=$(cd "${1:-$HERE/../..}" && pwd) || exit 1
shift
PORT=${SSID_TEST_PORT:-2753}

port_busy() {
    ss -ltn 2>/dev/null | grep -q "[:.]$PORT " || curl -s -o /dev/null "http://127.0.0.1:$PORT/"
}

if port_busy; then
    echo "port $PORT is already in use; set SSID_TEST_PORT to a free port"
    exit 1
fi

WORK=$(mktemp -d "${TMPDIR:-/tmp}/ssid-test.XXXXXX") || exit 1
if [ -n "$KEEP" ]; then echo "work dir: $WORK"; else trap 'rm -rf "$WORK"' EXIT; fi

# Read pace: poll overlaps reading the capture
pace() {
    case "$1" in
        poll)   echo "pps=10000" ;;
        *)      echo "realtime=false" ;;
    esac
}
ORDER="check poll"

fail=0
for sc in ${@:-$ORDER}; do
    mkdir -p "$WORK/$sc/home"
    python3 -I "$HERE/ssid_endpoint.py" gen "$WORK/$sc/ssids.pcap" || { echo "$sc: no pcap"; fail=1; continue; }

    printf "httpd.bind_address=127.0.0.1\nhttpd.port=%s\nkismet.remote_capture.enabled=false\nlogging.enabled=false\nhttpd.username=sstest\nhttpd.password=sstest\nkismet.helpers.path=%s\n" \
        "$PORT" "$K" > "$WORK/$sc/override.conf"

    (cd "$K" && KISMET_LOCK_ORDER_ABORT=1 exec ./kismet -f "$K/conf/kismet.conf" --homedir "$WORK/$sc/home" \
        --confdir "$K/conf" --datadir "$K" --no-ncurses --override "$WORK/$sc/override.conf" \
        -c "$WORK/$sc/ssids.pcap:type=pcapfile,$(pace "$sc")" \
        > "$WORK/$sc/kismet.log" 2>&1 < /dev/null) &
    pid=$!

    up=0
    for i in $(seq 1 240); do
        kill -0 $pid 2>/dev/null || break
        if curl -s -o /dev/null -u sstest:sstest "http://127.0.0.1:$PORT/system/status.json"; then
            up=1
            break
        fi
        sleep 0.5
    done

    result=""
    if [ $up = 1 ] && [ "$sc" = poll ]; then
        # Four pollers until the capture is read, then a few seconds more
        pollers=""
        for p in 1 2 3 4; do
            python3 -I "$HERE/ssid_endpoint.py" poll "$PORT" 40 > "$WORK/$sc/poll-$p.out" 2>&1 &
            pollers="$pollers $!"
        done
        for i in $(seq 1 120); do
            kill -0 $pid 2>/dev/null || break
            grep -q "end of pcapfile reached" "$WORK/$sc/kismet.log" && break
            sleep 0.5
        done
        grep -q "end of pcapfile reached" "$WORK/$sc/kismet.log" || result="not-read"
        wait $pollers
        for p in 1 2 3 4; do
            read -r n errors < "$WORK/$sc/poll-$p.out"
            [ "$errors" = 0 ] && [ "${n:-0}" -gt 0 ] || result="$result poll$p:${n:-?}/${errors:-?}"
        done
        [ -n "$result" ] || result="-"
    elif [ $up = 1 ]; then
        for i in $(seq 1 240); do
            kill -0 $pid 2>/dev/null || break
            grep -q "end of pcapfile reached" "$WORK/$sc/kismet.log" && break
            sleep 0.5
        done
        sleep 2
        result=$(python3 -I "$HERE/ssid_endpoint.py" check "$PORT" 2>&1 | tail -1)
    else
        result="not-started"
    fi

    alive=1
    kill -0 $pid 2>/dev/null || alive=0
    kill $pid 2>/dev/null; wait $pid 2>/dev/null
    if [ $alive = 0 ] || grep -q "Uncaught exception\|lock order\|ThreadSanitizer\|AddressSanitizer" "$WORK/$sc/kismet.log"; then
        result="$result server"
    fi

    if [ "$result" = "-" ]; then
        echo "ok   $sc: passed"
    else
        echo "FAIL $sc: $result"; tail -3 "$WORK/$sc/kismet.log"
        fail=1
    fi
done

exit $fail
