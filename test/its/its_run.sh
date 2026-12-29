#!/bin/bash
# Replay the ITS-G5 test pcaps (its_pcaps.py) through a Kismet build and check the result
# (its_check.py): ITS stations with their its.device records (station id from their CAMs, the
# newest DENM in last_denm), reported positions (an unknown heading 0 and not marked valid, a
# CAM's altitude), relayed packets only counted, the contents (station id, type, altitude) of
# CAMs over 1 km from their packet's sender position ignored and counted while the header's
# position, speed and heading are used, the ITS view, device rules over its.device fields, and no
# alerts; "logs" also the kismetdb rows, KML and GPX exports and both WiGLE CSVs;
# "hidedata" and "nodecode" that nothing is decoded; "noview" the view turned off; "forged" that
# CAMs claiming an AP's and a client's addresses change neither, reach no log or export, and
# raise DOT11OCBSPOOF; "forgefirst" that the same CAMs sent before the AP and client are seen
# are dropped (ITS type, its.device, reported position) once they are, with the alert; "unsigned"
# that dot11.its.alert_unsigned raises DOT11ITSUNSIGNED once for each station sending unsigned
# CAMs or DENMs of its own and for no other, "unsignedrate" that a rate limited one is raised
# later, and "hidedata" and "nodecode" that Kismet says the alert can't work.
# Each scenario runs in its own Kismet instance.
#
# Usage: test/its/its_run.sh [kismet build dir] [scenario...]
# Needs python3, curl and ss; uses port $ITS_TEST_PORT (2682 by default) on 127.0.0.1, and no
# remote capture port, so it can run next to a Kismet server.  Work files go under $TMPDIR; set
# KEEP=1 to keep them.

HERE=$(cd "$(dirname "$0")" && pwd)
K=$(cd "${1:-$HERE/../..}" && pwd) || exit 1
shift
PORT=${ITS_TEST_PORT:-2682}
ORDER="its logs hidedata nodecode noview forged forgefirst unsigned unsignedrate"

for b in kismet kismet_cap_pcapfile log_tools/kismetdb_to_wiglecsv log_tools/kismetdb_to_kml \
        log_tools/kismetdb_to_gpx; do
    [ -x "$K/$b" ] || { echo "FAIL $K/$b not built"; exit 1; }
done

if ss -ltn 2>/dev/null | grep -q "[:.]$PORT " || curl -s -o /dev/null "http://127.0.0.1:$PORT/"; then
    echo "port $PORT is already in use; set ITS_TEST_PORT to a free port"
    exit 1
fi

WORK=$(mktemp -d "${TMPDIR:-/tmp}/its-test.XXXXXX") || exit 1
if [ -n "$KEEP" ]; then echo "work dir: $WORK"; else trap 'rm -rf "$WORK"' EXIT; fi

fail=0
for sc in ${@:-$ORDER}; do
    d=$WORK/$sc
    mkdir -p "$d/home" "$d/logs"
    gen=its
    case "$sc" in
        forged|forgefirst|unsigned|unsignedrate) gen=$sc ;;
    esac
    python3 -I "$HERE/its_pcaps.py" "$gen" "$d" > /dev/null || { echo "FAIL $sc: no pcap"; fail=1; continue; }

    {
        echo "httpd.bind_address=127.0.0.1"
        echo "httpd.port=$PORT"
        echo "httpd.username=itstest"
        echo "httpd.password=itstest"
        echo "kismet.remote_capture.enabled=false"
        echo "kismet.helpers.path=$K"
        case "$sc" in
            hidedata) echo "dot11.hide_data=true"; echo "dot11.its.alert_unsigned=true" ;;
            nodecode) echo "dot11.its.decode=false"; echo "dot11.its.alert_unsigned=true" ;;
            noview) echo "dot11.views.its=false" ;;
            unsigned) echo "dot11.its.alert_unsigned=true" ;;
            unsignedrate)
                echo "dot11.its.alert_unsigned=true"
                echo "alerts.rate.dot11itsunsigned.burst=1/sec" ;;
        esac
        if [ "$sc" = logs ] || [ "$sc" = forged ] || [ "$sc" = forgefirst ]; then
            echo "logging.enabled=true"
            echo "logging.types=kismet,wiglecsv"
            echo "logging.prefix=$d/logs/"
            echo "logging.title=its"
            echo "kismet.gps=virtual:lat=-29.0,lon=-139.0,alt=0"
        else
            echo "logging.enabled=false"
        fi
    } > "$d/override.conf"

    # The -1 pcap is throttled so its frames follow every frame of the others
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

    python3 -I "$HERE/its_check.py" probe "$PORT" "$d" || { echo "FAIL $sc: probe"; fail=1; }
    kill $pid
    for i in $(seq 1 60); do kill -0 $pid 2>/dev/null || break; sleep 0.5; done
    kill -0 $pid 2>/dev/null && { kill -KILL $pid; echo "FAIL $sc: Kismet did not stop"; fail=1; }
    wait $pid 2>/dev/null
    [ -f "$d/probe.json" ] || continue

    if grep -v "Remote side closed read pipe" "$d/kismet.log" | grep -E "FATAL|lock order|Uncaught"; then
        echo "FAIL $sc: errors in the server output"; fail=1; continue
    fi

    want=0
    case "$sc" in hidedata|nodecode) want=1 ;; esac
    got=$(grep -c "dot11.its.alert_unsigned is set, but" "$d/kismet.log")
    if [ "$got" != $want ]; then
        echo "FAIL $sc: $got messages that DOT11ITSUNSIGNED can't be raised"; fail=1; continue
    fi

    logs=()
    if [ "$sc" = logs ] || [ "$sc" = forged ] || [ "$sc" = forgefirst ]; then
        live=$(ls "$d"/logs/*.wiglecsv 2>/dev/null | head -1)
        db=$(ls "$d"/logs/*.kismet 2>/dev/null | head -1)
        if [ -z "$live" ] || [ -z "$db" ]; then
            echo "FAIL $sc: no WiGLE CSV or kismetdb log"; fail=1; continue
        fi
        conv=$d/converted.csv
        if ! "$K/log_tools/kismetdb_to_wiglecsv" --in "$db" --out "$conv" --force --rate-limit 0 \
                > "$d/convert.log" 2>&1; then
            if grep -q "No records saved" "$d/convert.log"; then
                conv=-
            else
                echo "FAIL $sc: kismetdb_to_wiglecsv"; tail -3 "$d/convert.log"; fail=1; continue
            fi
        fi
        if ! "$K/log_tools/kismetdb_to_kml" --in "$db" --out "$d/its.kml" --force > "$d/kml.log" 2>&1 ||
                ! "$K/log_tools/kismetdb_to_gpx" --in "$db" --out "$d/its.gpx" --force > "$d/gpx.log" 2>&1; then
            echo "FAIL $sc: kismetdb_to_kml / _gpx"; tail -3 "$d/kml.log" "$d/gpx.log"; fail=1; continue
        fi
        logs=("$db" "$live" "$conv" "$d/its.kml" "$d/its.gpx")
    fi

    if got=$(python3 -I "$HERE/its_check.py" check "$sc" "$d" "${logs[@]}" 2>&1); then
        echo "ok   $sc: $got"
    else
        echo "FAIL $sc: $got"
        fail=1
    fi
done

exit $fail
