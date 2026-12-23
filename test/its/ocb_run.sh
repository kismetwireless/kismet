#!/bin/bash
# Replay the 802.11 OCB (802.11p) test pcaps (ocb_pcaps.py) through a Kismet build and check the
# device list (ocb_check.py): OCB stations shown as "Wi-Fi OCB" with their signal, a unicast OCB
# receiver not shown as ad-hoc, and APs, clients and WDS devices whose addresses OCB frames claim
# keeping their type, signal and per-source records, in either order; "ocb_ap" that OCB stations
# that become an AP or its clients take the BSS channel; "rx_only" that forged frames to an ITS
# station leave it an ITS station, and its own association makes it a client; "named_bss" that
# forged beacons, probe responses, IBSS beacons and WDS frames naming one do too, while the SSID
# alerts still fire; "ocb_wds" that an OCB station seen as a WDS source keeps that role when it
# sends null data.  "logs" also checks that
# the live WiGLE CSV and kismetdb_to_wiglecsv list the AP from its beacons only; "subtype6" that
# management subtype 6 frames outside OCB stay unclassified, as before; "dupes_ta" that a
# duplicate Timing Advertisement adds its signal.  Each scenario runs in its own Kismet instance;
# every JSON reply, CSV file and kismetdb row is parsed strictly.
#
# Usage: test/its/ocb_run.sh [kismet build dir] [scenario...]
# Needs python3, curl and ss; uses port $ITS_TEST_PORT (2681 by default) on 127.0.0.1, and no
# remote capture port, so it can run next to a Kismet server.  Work files go under $TMPDIR; set
# KEEP=1 to keep them.

HERE=$(cd "$(dirname "$0")" && pwd)
K=$(cd "${1:-$HERE/../..}" && pwd) || exit 1
shift
PORT=${ITS_TEST_PORT:-2681}
ORDER="ocb forged forged_dupes forged_persource order ocb_ap rx_only named_bss ocb_wds wds logs subtype6 dupes_ta"

for b in kismet kismet_cap_pcapfile log_tools/kismetdb_to_wiglecsv; do
    [ -x "$K/$b" ] || { echo "FAIL $K/$b not built"; exit 1; }
done

if ss -ltn 2>/dev/null | grep -q "[:.]$PORT " || curl -s -o /dev/null "http://127.0.0.1:$PORT/"; then
    echo "port $PORT is already in use; set ITS_TEST_PORT to a free port"
    exit 1
fi

WORK=$(mktemp -d "${TMPDIR:-/tmp}/its-ocb-test.XXXXXX") || exit 1
if [ -n "$KEEP" ]; then echo "work dir: $WORK"; else trap 'rm -rf "$WORK"' EXIT; fi

fail=0
for sc in ${@:-$ORDER}; do
    d=$WORK/$sc
    mkdir -p "$d/home" "$d/logs"
    gen=$sc
    case "$sc" in forged_dupes|forged_persource) gen=forged ;; esac
    python3 -I "$HERE/ocb_pcaps.py" "$gen" "$d" > /dev/null || { echo "FAIL $sc: no pcap"; fail=1; continue; }

    {
        echo "httpd.bind_address=127.0.0.1"
        echo "httpd.port=$PORT"
        echo "httpd.username=itstest"
        echo "httpd.password=itstest"
        echo "kismet.remote_capture.enabled=false"
        echo "kismet.helpers.path=$K"
        [ "$sc" = forged_persource ] && echo "tracker.devices.per_source_stats=true"
        if [ "$sc" = logs ] || [ "$sc" = subtype6 ]; then
            echo "logging.enabled=true"
            echo "logging.types=kismet,wiglecsv"
            echo "logging.prefix=$d/logs/"
            echo "logging.title=its"
            echo "kismet.gps=virtual:lat=-30.0,lon=-140.0,alt=0"
        else
            echo "logging.enabled=false"
        fi
    } > "$d/override.conf"

    # The second pcap is throttled so its frames follow every frame of the first; forged_dupes
    # reads each pcap twice (its own copy per source), so the second copy's frames are duplicates
    src=()
    nsrc=0
    copies=1
    [ "$sc" = forged_dupes ] && copies=2
    for f in "$d"/*.pcap; do
        opt="realtime=false"
        case "$f" in *-1.pcap) opt="pps=10" ;; esac
        for c in $(seq 1 $copies); do
            cp "$f" "${f%.pcap}.c$c.pcap"
            src+=(-c "${f%.pcap}.c$c.pcap:type=pcapfile,$opt")
            nsrc=$((nsrc + 1))
        done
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

    curl -s -u itstest:itstest -o "$d/devices.json" \
        http://127.0.0.1:$PORT/devices/views/all/last-time/0/devices.json
    [ "$sc" = named_bss ] && curl -s -u itstest:itstest -o "$d/alerts.json" \
        http://127.0.0.1:$PORT/alerts/all_alerts.json
    kill $pid
    for i in $(seq 1 60); do kill -0 $pid 2>/dev/null || break; sleep 0.5; done
    kill -0 $pid 2>/dev/null && { kill -KILL $pid; echo "FAIL $sc: Kismet did not stop"; fail=1; }
    wait $pid 2>/dev/null

    if grep -v "Remote side closed read pipe" "$d/kismet.log" | grep -E "FATAL|lock order|Uncaught"; then
        echo "FAIL $sc: errors in the server output"; fail=1; continue
    fi

    logs=()
    [ "$sc" = named_bss ] && logs=("$d/alerts.json")
    if [ "$sc" = logs ] || [ "$sc" = subtype6 ]; then
        live=$(ls "$d"/logs/*.wiglecsv 2>/dev/null | head -1)
        db=$(ls "$d"/logs/*.kismet 2>/dev/null | head -1)
        if [ -z "$live" ] || [ -z "$db" ]; then
            echo "FAIL $sc: no WiGLE CSV or kismetdb log"; fail=1; continue
        fi
        # No rate limit, so every packet of the AP makes a row the check can count; with no rows
        # the tool keeps no file and fails, which the check reads as "-"
        conv=$d/converted.csv
        if ! "$K/log_tools/kismetdb_to_wiglecsv" --in "$db" --out "$conv" --force --rate-limit 0 \
                > "$d/convert.log" 2>&1; then
            if grep -q "No records saved" "$d/convert.log"; then
                conv=-
            else
                echo "FAIL $sc: kismetdb_to_wiglecsv"; tail -3 "$d/convert.log"; fail=1; continue
            fi
        fi
        logs=("$db" "$live" "$conv")
    fi

    if got=$(python3 -I "$HERE/ocb_check.py" "$sc" "$d/devices.json" "${logs[@]}" 2>&1); then
        echo "ok   $sc: $got"
    else
        echo "FAIL $sc: $got"
        fail=1
    fi
done

exit $fail
