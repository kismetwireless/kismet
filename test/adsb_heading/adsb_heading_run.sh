#!/bin/bash
# Replay ADS-B frames (adsb_heading.py) from a kismetdb log through a Kismet build and check
# that a heading an aircraft reported is kept, marked valid, and that one it never reported is
# 0 and not marked valid.
#
# Usage: test/adsb_heading/adsb_heading_run.sh [kismet build dir]
# Needs python3 and curl; uses port $ADSB_TEST_PORT (2684 by default) on 127.0.0.1.  Work files
# go under $TMPDIR; set KEEP=1 to keep them.

HERE=$(cd "$(dirname "$0")" && pwd)
K=$(cd "${1:-$HERE/../..}" && pwd) || exit 1
PORT=${ADSB_TEST_PORT:-2684}

for b in kismet kismet_cap_kismetdb; do
    [ -x "$K/$b" ] || { echo "FAIL $K/$b not built"; exit 1; }
done

if curl -s -o /dev/null "http://127.0.0.1:$PORT/"; then
    echo "port $PORT is already in use; set ADSB_TEST_PORT to a free port"
    exit 1
fi

WORK=$(mktemp -d "${TMPDIR:-/tmp}/adsb-heading.XXXXXX") || exit 1
if [ -n "$KEEP" ]; then echo "work dir: $WORK"; else trap 'rm -rf "$WORK"' EXIT; fi
mkdir -p "$WORK/home"

python3 -I "$HERE/adsb_heading.py" build "$WORK/adsb.kismet" || { echo "FAIL: no kismetdb"; exit 1; }

cat > "$WORK/override.conf" <<EOF
httpd.bind_address=127.0.0.1
httpd.port=$PORT
httpd.username=adsbtest
httpd.password=adsbtest
kismet.remote_capture.enabled=false
kismet.helpers.path=$K
logging.enabled=false
EOF

(cd "$K" && KISMET_LOCK_ORDER_ABORT=1 exec ./kismet -f "$K/conf/kismet.conf" --homedir "$WORK/home" \
    --confdir "$K/conf" --datadir "$K" --no-ncurses --override "$WORK/override.conf" \
    -c "$WORK/adsb.kismet:type=kismetdb" > "$WORK/kismet.log" 2>&1 < /dev/null) &
pid=$!

done_reading=0
for i in $(seq 1 240); do
    kill -0 $pid 2>/dev/null || break
    if grep -q "all packets and data processed" "$WORK/kismet.log"; then
        done_reading=1
        break
    fi
    sleep 0.5
done

fail=0
if [ $done_reading = 0 ]; then
    echo "FAIL: Kismet did not start or replay the log:"; tail -5 "$WORK/kismet.log"
    fail=1
else
    sleep 2
    curl -s -f -u adsbtest:adsbtest -o "$WORK/devices.json" \
        "http://127.0.0.1:$PORT/devices/views/all/last-time/0/devices.json" || { echo "FAIL: devices"; fail=1; }
fi

kill $pid 2>/dev/null
for i in $(seq 1 60); do kill -0 $pid 2>/dev/null || break; sleep 0.5; done
kill -0 $pid 2>/dev/null && { kill -KILL $pid; echo "FAIL: Kismet did not stop"; fail=1; }
wait $pid 2>/dev/null

# The helper's pipe closing at shutdown is expected
if grep -v "Remote side closed read pipe" "$WORK/kismet.log" | grep -E "FATAL|lock order|Uncaught"; then
    echo "FAIL: errors in the server output"; fail=1
fi

if [ $fail = 0 ]; then
    if got=$(python3 -I "$HERE/adsb_heading.py" check "$WORK/devices.json" 2>&1); then
        echo "ok   adsb heading: $got"
    else
        echo "FAIL adsb heading: $got"
        fail=1
    fi
fi

exit $fail
