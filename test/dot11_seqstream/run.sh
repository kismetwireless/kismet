#!/bin/bash
# Replay the shared sequence counter test pcaps through a Kismet build and check the DOT11KARMA
# alerts, the BSSIDs flagged for reason 4 and their counter ids against the expected ones
# (seqstream_check.py).  Each scenario runs in its own Kismet instance; every JSON reply is
# parsed as strict UTF-8.
#
# Usage: test/dot11_seqstream/run.sh [kismet build dir] [scenario...]
# Needs python3, curl and ss; uses port $SEQSTREAM_TEST_PORT (2617 by default) on 127.0.0.1,
# and no remote capture port or log files, so it can run next to a Kismet server.  Work files
# go under $TMPDIR; set KEEP=1 to keep them.

HERE=$(cd "$(dirname "$0")" && pwd)
K=$(cd "${1:-$HERE/../..}" && pwd) || exit 1
shift
PORT=${SEQSTREAM_TEST_PORT:-2617}

port_busy() {
    ss -ltn 2>/dev/null | grep -q "[:.]$PORT " || curl -s -o /dev/null "http://127.0.0.1:$PORT/"
}

if port_busy; then
    echo "port $PORT is already in use; set SEQSTREAM_TEST_PORT to a free port"
    exit 1
fi

WORK=$(mktemp -d "${TMPDIR:-/tmp}/seqstream-test.XXXXXX") || exit 1
if [ -n "$KEEP" ]; then echo "work dir: $WORK"; else trap 'rm -rf "$WORK"' EXIT; fi

# DOT11KARMA alerts for a shared counter, the least BSSIDs flagged for it, and the counter ids
# among them (one per pool), per scenario
expect() {
    case "$1" in
        pool12)     echo "1 10 1" ;;    # 12 BSSIDs beaconed in turn from one counter
        hostile)    echo "1 10 1" ;;    # the same with hostile SSIDs, the counter wrapping
        twosource)  echo "1 10 1" ;;    # two sources hearing every frame
        radiotap)   echo "1 10 1" ;;    # with the receiver's frequency known
        twopool)    echo "2 20 2" ;;    # two pools of 12 on two channels at once
        relearn)    echo "2 12 1" ;;    # the pool's counter restarts elsewhere; one id still
        pool9)      echo "0 0 0" ;;     # 9 BSSIDs: under dot11.karma.seq_min_bssids
        vap8)       echo "0 0 0" ;;     # an AP with 8 networks on one radio and one counter
        staircase)  echo "0 0 0" ;;     # 40 idle APs with counters one apart, beaconing in turn
        dense)      echo "0 0 0" ;;     # 120 independent APs, every beacon after unseen frames
        split)      echo "0 0 0" ;;     # the pool's BSSIDs alternating between two channels
        ignored)    echo "0 0 0" ;;     # the pool listed in dot11.karma.ignore_bssids by mask
        off)        echo "0 0 0" ;;     # dot11.karma.seq_detect=false
    esac
}
ORDER="pool12 hostile twosource radiotap twopool relearn pool9 vap8 staircase dense split ignored off"

extra() {
    case "$1" in
        ignored)    echo "dot11.karma.ignore_bssids=02:00:00:00:01:00/FF:FF:FF:FF:FF:00" ;;
        off)        echo "dot11.karma.seq_detect=false" ;;
    esac
}

fail=0
for sc in ${@:-$ORDER}; do
    mkdir -p "$WORK/$sc/home"
    python3 -I "$HERE/seqstream_pcaps.py" "$sc" "$WORK/$sc" > /dev/null || { echo "$sc: no pcap"; fail=1; continue; }

    # Scenario lines first: the first copy of a key in an override file wins
    { extra "$sc"
      printf "httpd.bind_address=127.0.0.1\nhttpd.port=%s\nkismet.remote_capture.enabled=false\n" "$PORT"
      printf "logging.enabled=false\nhttpd.username=seqtest\nhttpd.password=seqtest\nkismet.helpers.path=%s\n" "$K"
    } > "$WORK/$sc/override.conf"

    src=()
    npcap=0
    for f in "$WORK/$sc"/*.pcap; do
        # At capture speed: a pcap read flat out reorders frames across the worker threads far
        # more than live air does
        src+=(-c "$f:type=pcapfile,realtime=true")
        npcap=$((npcap + 1))
    done

    (cd "$K" && exec ./kismet -f "$K/conf/kismet.conf" --homedir "$WORK/$sc/home" --confdir "$K/conf" \
        --datadir "$K" --no-ncurses --override "$WORK/$sc/override.conf" "${src[@]}" \
        > "$WORK/$sc/kismet.log" 2>&1 < /dev/null) &
    pid=$!

    # Wait until every pcap has been read
    done_reading=0
    for i in $(seq 1 240); do
        kill -0 $pid 2>/dev/null || break
        if [ "$(grep -c "end of pcapfile reached" "$WORK/$sc/kismet.log")" -ge $npcap ]; then
            done_reading=1
            break
        fi
        sleep 0.5
    done
    if [ $done_reading = 0 ] || ! curl -s -o /dev/null "http://127.0.0.1:$PORT/"; then
        echo "FAIL $sc: Kismet did not start or read its sources:"; tail -5 "$WORK/$sc/kismet.log"
        kill $pid 2>/dev/null; wait $pid 2>/dev/null; fail=1; continue
    fi
    sleep 2

    curl -s -u seqtest:seqtest -o "$WORK/$sc/alerts.json" http://127.0.0.1:$PORT/alerts/all_alerts.json
    curl -s -u seqtest:seqtest -o "$WORK/$sc/view.json" \
        http://127.0.0.1:$PORT/devices/views/phydot11_karma/last-time/0/devices.json
    curl -s -u seqtest:seqtest -o "$WORK/$sc/devices.json" \
        http://127.0.0.1:$PORT/devices/views/all/last-time/0/devices.json

    # While the server runs: the check queries the karma view by counter id
    got=$(python3 -I "$HERE/seqstream_check.py" "$WORK/$sc" "$PORT" seqtest:seqtest 2> "$WORK/$sc/check.err")
    [ -n "$got" ] || got="invalid-json"
    kill $pid; wait $pid 2>/dev/null

    read -r want_alerts want_flagged want_ids <<< "$(expect "$sc")"
    read -r na nother nf nv nwifi nids bad <<< "$got"
    if [ "$na" = "$want_alerts" ] && [ "$nother" = 0 ] && [ "${nf:-0}" -ge "$want_flagged" ] 2>/dev/null &&
            [ "$nf" = "$nv" ] && { [ "$want_flagged" -gt 0 ] || [ "$nf" = 0 ]; } &&
            [ "${nwifi:-0}" -gt 0 ] 2>/dev/null && [ "$nids" = "$want_ids" ] && [ "$bad" = "-" ]; then
        echo "ok   $sc: shared counter alerts $na, flagged $nf (view $nv), counter ids $nids, $nwifi Wi-Fi devices"
    else
        echo "FAIL $sc: alerts/other karma alerts/flagged/view/devices/ids/problems '$got', expected" \
            "$want_alerts alerts, $want_flagged+ flagged, $want_ids ids"
        fail=1
    fi
done

exit $fail
