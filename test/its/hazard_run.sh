#!/bin/bash
# ITS hazard warnings (DENMs) end to end: each scenario's pcap (hazard_pcaps.py) is added as a
# source to its own Kismet instance while hazard_check.py listens for DOT11_ITS_HAZARD on the
# event bus, then the events, /phy/phy80211/its/hazards.json, the ITS status counters and the
# stations' newest DENM are checked, all parsed strictly.  Scenarios: new, changed and cancelled
# warnings; expiry by packet time and with the server idle; negation by another station;
# relayed and repeated DENMs; replayed, future-stamped and out-of-order DENMs; an update that was
# already over; a source whose clock is ahead; a flood of action ids from one station and from
# 200 addresses (dot11.its.hazards_max=64), and the same with room for all but what one station
# may raise; a station revoked as spoofed; tracking turned off.
#
# Usage: test/its/hazard_run.sh [kismet build dir] [scenario...]
# Needs python3, curl and ss; uses port $HAZARD_TEST_PORT (2683 by default) on 127.0.0.1, and no
# remote capture port, so it can run next to a Kismet server.  Work files go under $TMPDIR; set
# KEEP=1 to keep them.

HERE=$(cd "$(dirname "$0")" && pwd)
K=$(cd "${1:-$HERE/../..}" && pwd) || exit 1
shift
PORT=${HAZARD_TEST_PORT:-2683}
ORDER="hz_life hz_expire hz_negate hz_relayed hz_replay hz_over hz_ahead hz_flood hz_cap hz_revoke hz_off"

for b in kismet kismet_cap_pcapfile; do
    [ -x "$K/$b" ] || { echo "FAIL $K/$b not built"; exit 1; }
done

if ss -ltn 2>/dev/null | grep -q "[:.]$PORT " || curl -s -o /dev/null "http://127.0.0.1:$PORT/"; then
    echo "port $PORT is already in use; set HAZARD_TEST_PORT to a free port"
    exit 1
fi

WORK=$(mktemp -d "${TMPDIR:-/tmp}/hazard-test.XXXXXX") || exit 1
if [ -n "$KEEP" ]; then echo "work dir: $WORK"; else trap 'rm -rf "$WORK"' EXIT; fi

fail=0
for sc in ${@:-$ORDER}; do
    d=$WORK/$sc
    mkdir -p "$d/home"
    python3 -I "$HERE/hazard_pcaps.py" "$sc" "$d" > /dev/null || { echo "FAIL $sc: no pcap"; fail=1; continue; }
    {
        case "$sc" in
            hz_flood) echo "dot11.its.hazards_max=64" ;;
            hz_off) echo "dot11.its.hazards_max=0" ;;
        esac
        echo "httpd.bind_address=127.0.0.1"
        echo "httpd.port=$PORT"
        echo "httpd.username=itstest"
        echo "httpd.password=itstest"
        echo "kismet.remote_capture.enabled=false"
        echo "kismet.helpers.path=$K"
        echo "logging.enabled=false"
    } > "$d/override.conf"

    (cd "$K" && KISMET_LOCK_ORDER_ABORT=1 exec ./kismet -f "$K/conf/kismet.conf" --homedir "$d/home" \
        --confdir "$K/conf" --datadir "$K" --no-ncurses --override "$d/override.conf" \
        > "$d/kismet.log" 2>&1 < /dev/null) &
    pid=$!

    up=0
    for i in $(seq 1 120); do
        kill -0 $pid 2>/dev/null || break
        if curl -s -o /dev/null "http://127.0.0.1:$PORT/"; then
            up=1
            break
        fi
        sleep 0.5
    done
    if [ $up = 0 ]; then
        echo "FAIL $sc: Kismet did not start:"; tail -5 "$d/kismet.log"
        kill $pid 2>/dev/null; wait $pid 2>/dev/null; fail=1; continue
    fi

    got=$(python3 -I "$HERE/hazard_check.py" "$sc" "$PORT" "$d" "$d/$sc-0.pcap" "$d/kismet.log" 2>&1)
    rc=$?

    kill $pid
    for i in $(seq 1 60); do kill -0 $pid 2>/dev/null || break; sleep 0.5; done
    kill -0 $pid 2>/dev/null && { kill -KILL $pid; echo "FAIL $sc: Kismet did not stop"; fail=1; }
    wait $pid 2>/dev/null

    if grep -v "Remote side closed read pipe" "$d/kismet.log" | grep -E "FATAL|lock order|Uncaught"; then
        echo "FAIL $sc: errors in the server output"; fail=1; continue
    fi

    if [ $rc = 0 ]; then
        echo "ok   $sc: $got"
    else
        echo "FAIL $sc: $got"
        fail=1
    fi
done

exit $fail
