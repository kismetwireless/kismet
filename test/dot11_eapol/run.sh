#!/bin/bash
# Replay EAPOL frames whose 802.1X header declares more or less than the frame carries through a
# Kismet build, and check which raise the RTL8195 long key alert.  Each scenario runs in its own
# Kismet instance, since alerts are throttled by wall clock.  Every JSON reply is parsed as strict
# UTF-8.
#
# Usage: test/dot11_eapol/run.sh [kismet build dir] [scenario...]
# Needs python3, curl and ss; uses port $EAPOL_TEST_PORT (2674 by default) on 127.0.0.1, and no
# remote capture port or log files, so it can run next to a Kismet server.  Work files go under
# $TMPDIR; set KEEP=1 to keep them.

HERE=$(cd "$(dirname "$0")" && pwd)
K=$(cd "${1:-$HERE/../..}" && pwd) || exit 1
shift
PORT=${EAPOL_TEST_PORT:-2674}

WORK=$(mktemp -d "${TMPDIR:-/tmp}/eapol-test.XXXXXX") || exit 1
if [ -n "$KEEP" ]; then echo "work dir: $WORK"; else trap 'rm -rf "$WORK"' EXIT; fi

printf "httpd.bind_address=127.0.0.1\nhttpd.port=%s\nkismet.remote_capture.enabled=false\nlogging.enabled=false\nhttpd.username=eapoltest\nhttpd.password=eapoltest\nkismet.helpers.path=%s\n" \
    "$PORT" "$K" > "$WORK/override.conf"

python3 -I "$HERE/eapol_pcaps.py" list > "$WORK/scenarios.txt" || { echo "FAIL: no scenario list"; exit 1; }

fail=0
for sc in ${@:-$(cut -d' ' -f1 "$WORK/scenarios.txt")}; do
    want=$(awk -v s="$sc" '$1 == s { print $2 }' "$WORK/scenarios.txt")
    if [ -z "$want" ]; then echo "FAIL $sc: unknown scenario"; fail=1; continue; fi

    if ss -ltn 2>/dev/null | grep -q "[:.]$PORT " || curl -s -o /dev/null "http://127.0.0.1:$PORT/"; then
        echo "port $PORT is already in use; set EAPOL_TEST_PORT to a free port"
        exit 1
    fi

    mkdir -p "$WORK/$sc/home"
    python3 -I "$HERE/eapol_pcaps.py" "$sc" "$WORK/$sc/eapol.pcap" || { echo "FAIL $sc: no pcap"; fail=1; continue; }

    (cd "$K" && exec ./kismet -f "$K/conf/kismet.conf" --homedir "$WORK/$sc/home" --confdir "$K/conf" \
        --datadir "$K" --no-ncurses --override "$WORK/override.conf" \
        -c "$WORK/$sc/eapol.pcap:type=pcapfile,realtime=false" > "$WORK/$sc/kismet.log" 2>&1 < /dev/null) &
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

    curl -s -u eapoltest:eapoltest -o "$WORK/$sc/alerts.json" http://127.0.0.1:$PORT/alerts/all_alerts.json
    curl -s -u eapoltest:eapoltest -o "$WORK/$sc/devices.json" http://127.0.0.1:$PORT/devices/views/all/last-time/0/devices.json
    kill $pid; wait $pid 2>/dev/null

    python3 -I - "$sc" "$want" "$WORK/$sc/alerts.json" "$WORK/$sc/devices.json" <<'EOF' || fail=1
import json, sys

def load(path):
    with open(path, "rb") as f:
        return json.loads(f.read().decode("utf-8", "strict"),
                parse_constant=lambda c: (_ for _ in ()).throw(ValueError(c)))

sc, want = sys.argv[1], sys.argv[2] == "alert"
alerts = [a for a in load(sys.argv[3]) if a["kismet.alert.header"] == "RTL8195VD1406"]
macs = {d["kismet.device.base.macaddr"].lower() for d in load(sys.argv[4])}

# Without the AP and client devices the EAPOL frame was never judged
if "02:00:00:00:57:01" not in macs or "06:00:00:00:57:02" not in macs:
    print("FAIL %s: the access point and client were not both seen" % sc)
    sys.exit(1)
if bool(alerts) != want:
    print("FAIL %s: RTL8195 alert %s" % (sc, "missing" if want else "raised"))
    sys.exit(1)
print("ok   %s: RTL8195 alert %s" % (sc, alerts[0]["kismet.alert.text"] if alerts else "none"))
EOF
done
exit $fail
