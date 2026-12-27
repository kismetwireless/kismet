#!/bin/bash
# Sets and removes MACs in the class and packet filters (kismetdb_devices, kismetdb_packets,
# dot11_content) and reads each filter back after every change, as json, prettyjson, ekjson,
# itjson and tjson, then does the same from several clients at once (check.py).  Fails if a
# read-back doesn't strict-parse to the entries set, or if Kismet stops or logs a fatal error.
#
# Usage: test/filter_readback/run.sh [kismet build dir]
# Needs python3, curl and ss; uses port $FILTER_READBACK_TEST_PORT (2745 by default) on
# 127.0.0.1, and no remote capture port.  A kismetdb log in the work dir registers the
# kismetdb filter routes.

HERE=$(cd "$(dirname "$0")" && pwd)
K=$(cd "${1:-$HERE/../..}" && pwd) || exit 1
PORT=${FILTER_READBACK_TEST_PORT:-2745}
URL=http://127.0.0.1:$PORT

[ -x "$K/kismet" ] || { echo "FAIL $K/kismet not built"; exit 1; }

if ss -ltn 2>/dev/null | grep -q "[:.]$PORT " || curl -s -o /dev/null -m 2 "$URL/"; then
    echo "FAIL: port $PORT is already in use; set FILTER_READBACK_TEST_PORT to a free port"
    exit 1
fi

WORK=$(mktemp -d "${TMPDIR:-/tmp}/filter-readback.XXXXXX") || { echo "FAIL: mktemp"; exit 1; }
if [ -n "$KEEP" ]; then echo "work dir: $WORK"; else trap 'rm -rf "$WORK"' EXIT; fi

mkdir -p "$WORK/home" "$WORK/logs"
printf "httpd.bind_address=127.0.0.1\nhttpd.port=%s\nkismet.remote_capture.enabled=false\n" "$PORT" \
    > "$WORK/override.conf"
printf "logging.enabled=true\nlogging.types=kismet\nlogging.prefix=%s\nlogging.title=filtertest\n" \
    "$WORK/logs" >> "$WORK/override.conf"

(cd "$K" && KISMET_LOCK_ORDER_ABORT=1 exec ./kismet -f "$K/conf/kismet.conf" --homedir "$WORK/home" \
    --confdir "$K/conf" --datadir "$K" --no-ncurses --override "$WORK/override.conf" \
    > "$WORK/kismet.log" 2>&1 < /dev/null) &
pid=$!

up=0
for i in $(seq 1 60); do
    kill -0 $pid 2>/dev/null || break
    curl -s -o /dev/null "$URL/session/check_setup_ok" && { up=1; break; }
    sleep 0.5
done
if [ $up = 0 ]; then
    echo "FAIL: Kismet did not start:"; tail -5 "$WORK/kismet.log"; kill $pid 2>/dev/null; wait $pid; exit 1
fi

fail=0
python3 -I "$HERE/check.py" "$URL" filtertest filtertest || fail=1

if kill -0 $pid 2>/dev/null; then
    kill $pid
    for i in $(seq 1 60); do kill -0 $pid 2>/dev/null || break; sleep 0.5; done
    kill -0 $pid 2>/dev/null && { kill -KILL $pid; echo "FAIL: Kismet did not stop"; fail=1; }
    wait $pid 2>/dev/null
else
    wait $pid
    echo "FAIL: Kismet exited during the test (status $?)"
    fail=1
fi

if grep -E -m 5 'FATAL|AddressSanitizer|runtime error:|Segmentation|SIGSEGV' "$WORK/kismet.log"; then
    echo "FAIL: fatal error in the Kismet log ($WORK/kismet.log)"
    fail=1
fi

if [ $fail = 0 ]; then echo "PASS filter read-back"; else tail -20 "$WORK/kismet.log"; echo "FAIL filter read-back"; fi
exit $fail
