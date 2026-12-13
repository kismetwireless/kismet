#!/bin/bash
# Replay beacons and probe responses captured short (cut on element boundaries and inside
# elements) through a Kismet build: no CRYPTODROP, ADVCRYPTCHANGE or DOT11D for the cuts, the
# SSID records keep the encryption, MFP, WPS, country and rate of a complete frame, and the
# uncut changes still alert, as do frames short only by an FCS, twins padded past the capture
# length, encryption a cut frame showed and the complete one lacks, and changes after a complete
# frame that matches a cut one.  Each scenario runs in its own Kismet instance; every JSON reply
# is parsed as strict UTF-8.
#
# Usage: test/dot11_cut_frames/run.sh [kismet build dir] [scenario...]
# Needs python3, curl and ss; uses port $CUT_TEST_PORT (2619 by default) on 127.0.0.1, and no
# remote capture port or log files, so it can run next to a Kismet server.  Work files go under
# $TMPDIR; set KEEP=1 to keep them.

HERE=$(cd "$(dirname "$0")" && pwd)
K=$(cd "${1:-$HERE/../..}" && pwd) || exit 1
shift
PORT=${CUT_TEST_PORT:-2619}

port_busy() {
    ss -ltn 2>/dev/null | grep -q "[:.]$PORT " || curl -s -o /dev/null "http://127.0.0.1:$PORT/"
}

if port_busy; then
    echo "port $PORT is already in use; set CUT_TEST_PORT to a free port"
    exit 1
fi

WORK=$(mktemp -d "${TMPDIR:-/tmp}/cut-test.XXXXXX") || exit 1
if [ -n "$KEEP" ]; then echo "work dir: $WORK"; else trap 'rm -rf "$WORK"' EXIT; fi

ORDER="beacon_cuts proberesp_cuts beacon_cut_last proberesp_cut_last radiotap_fcs first_seen_cut
       mixed_cut mixed_drop uncut_changes cut_country_present mbssid_cut oversize_twin fcs_chopped
       cut_then_drop cut_prefix"

fail=0
for sc in ${@:-$ORDER}; do
    mkdir -p "$WORK/$sc/home"
    python3 -I "$HERE/cut_pcaps.py" "$sc" "$WORK/$sc" > /dev/null || { echo "FAIL $sc: no pcap"; fail=1; continue; }

    { printf "httpd.bind_address=127.0.0.1\nhttpd.port=%s\nkismet.remote_capture.enabled=false\nlogging.enabled=false\n" "$PORT"
      printf "httpd.username=cuttest\nhttpd.password=cuttest\nkismet.helpers.path=%s\n" "$K"
      for a in cryptodrop advcryptchange dot11d; do
          printf "alerts.rate.%s.limit=1000/min\nalerts.rate.%s.burst=1000/sec\n" "$a" "$a"
      done; } > "$WORK/$sc/override.conf"

    (cd "$K" && KISMET_LOCK_ORDER_ABORT=1 exec ./kismet -f "$K/conf/kismet.conf" --homedir "$WORK/$sc/home" \
        --confdir "$K/conf" --datadir "$K" --no-ncurses --override "$WORK/$sc/override.conf" \
        -c "$WORK/$sc/$sc.pcap:type=pcapfile,realtime=false" > "$WORK/$sc/kismet.log" 2>&1 < /dev/null) &
    pid=$!

    done_reading=0
    for i in $(seq 1 240); do
        kill -0 $pid 2>/dev/null || break
        if grep -q "end of pcapfile reached" "$WORK/$sc/kismet.log"; then
            done_reading=1
            break
        fi
        sleep 0.5
    done
    if [ $done_reading = 0 ] || ! kill -0 $pid 2>/dev/null || ! curl -s -o /dev/null "http://127.0.0.1:$PORT/"; then
        echo "FAIL $sc: Kismet did not start or read its source:"; tail -5 "$WORK/$sc/kismet.log"
        kill $pid 2>/dev/null; wait $pid 2>/dev/null; fail=1; continue
    fi
    sleep 2

    curl -s -u cuttest:cuttest -o "$WORK/$sc/alerts.json" http://127.0.0.1:$PORT/alerts/all_alerts.json
    curl -s -u cuttest:cuttest -o "$WORK/$sc/devices.json" http://127.0.0.1:$PORT/devices/views/all/devices.json
    kill $pid; wait $pid 2>/dev/null

    got=$(python3 -I "$HERE/check.py" "$WORK/$sc")
    [ -n "$got" ] || got="invalid-json -"
    read -r na problems <<< "$got"
    if [ "$problems" = "-" ]; then
        echo "ok   $sc: $na checks"
    else
        echo "FAIL $sc: $problems"
        fail=1
    fi
done

exit $fail
