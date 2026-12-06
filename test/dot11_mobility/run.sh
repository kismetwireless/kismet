#!/bin/bash
# Replay the 802.11r mobility domain test pcaps through a Kismet build and check the mobility
# domain and crypt fields of the advertised and probed SSIDs.  Each scenario runs in its own
# Kismet instance; every JSON reply is parsed as strict UTF-8.
#
# Usage: test/dot11_mobility/run.sh [kismet build dir] [scenario...]
# Needs python3, curl and ss; uses port $MOBILITY_TEST_PORT (2616 by default) on 127.0.0.1, and
# no remote capture port or log files, so it can run next to a Kismet server.  Work files go
# under $TMPDIR; set KEEP=1 to keep them.

HERE=$(cd "$(dirname "$0")" && pwd)
K=$(cd "${1:-$HERE/../..}" && pwd) || exit 1
shift
PORT=${MOBILITY_TEST_PORT:-2616}

if ss -ltn 2>/dev/null | grep -q "[:.]$PORT " || curl -s -o /dev/null "http://127.0.0.1:$PORT/"; then
    echo "port $PORT is already in use; set MOBILITY_TEST_PORT to a free port"
    exit 1
fi

WORK=$(mktemp -d "${TMPDIR:-/tmp}/mobility-test.XXXXXX") || exit 1
if [ -n "$KEEP" ]; then echo "work dir: $WORK"; else trap 'rm -rf "$WORK"' EXIT; fi

# Expected "advertised mobility, domain, probed mobility, domain, RSN"
expect() {
    case "$1" in
        rsn)        echo "0 0 0 0 1" ;;
        rsn_mdie)   echo "1 42330 1 42330 1" ;;
        mdie_rsn)   echo "1 42330 1 42330 1" ;;
        mdie)       echo "1 42330 1 42330 0" ;;
    esac
}
ORDER="rsn rsn_mdie mdie_rsn mdie"

printf "httpd.bind_address=127.0.0.1\nhttpd.port=%s\nkismet.remote_capture.enabled=false\nlogging.enabled=false\nhttpd.username=mobilitytest\nhttpd.password=mobilitytest\nkismet.helpers.path=%s\n" \
    "$PORT" "$K" > "$WORK/override.conf"

fail=0
for sc in ${@:-$ORDER}; do
    mkdir -p "$WORK/$sc/home"
    python3 -I "$HERE/mobility_pcaps.py" "$sc" "$WORK/$sc" > /dev/null || { echo "$sc: no pcap"; fail=1; continue; }

    src=()
    for f in "$WORK/$sc"/*.pcap; do src+=(-c "$f:type=pcapfile,realtime=false"); done

    (cd "$K" && exec ./kismet -f "$K/conf/kismet.conf" --homedir "$WORK/$sc/home" --confdir "$K/conf" \
        --datadir "$K" --no-ncurses --override "$WORK/override.conf" "${src[@]}" \
        > "$WORK/$sc/kismet.log" 2>&1 < /dev/null) &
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
    if [ $done_reading = 0 ] || ! curl -s -o /dev/null "http://127.0.0.1:$PORT/"; then
        echo "FAIL $sc: Kismet did not start or read its source:"; tail -5 "$WORK/$sc/kismet.log"
        kill $pid 2>/dev/null; wait $pid 2>/dev/null; fail=1; continue
    fi
    sleep 2

    curl -s -u mobilitytest:mobilitytest -o "$WORK/$sc/devices.json" \
        http://127.0.0.1:$PORT/devices/views/all/last-time/0/devices.json
    kill $pid; wait $pid 2>/dev/null

    got=$(python3 -I - "$WORK/$sc/devices.json" <<'EOF'
import json, sys
with open(sys.argv[1], "rb") as f:
    devs = json.loads(f.read().decode("utf-8", "strict"),
            parse_constant=lambda c: (_ for _ in ()).throw(ValueError(c)))
def entries(m): return list(m.values()) if isinstance(m, dict) else m if isinstance(m, list) else []
def dot11(mac):
    d = [v for v in devs if v["kismet.device.base.macaddr"] == mac and "dot11.device" in v]
    return d[0]["dot11.device"] if len(d) == 1 else {}
adv = entries(dot11("02:00:00:00:36:01").get("dot11.device.advertised_ssid_map"))
prb = entries(dot11("06:00:00:00:36:02").get("dot11.device.probed_ssid_map"))
if len(adv) != 1 or len(prb) != 1:
    print("records:adv=%d,probed=%d" % (len(adv), len(prb)))
    sys.exit()
a, p = adv[0], prb[0]
rsn = 1 if a["dot11.advertisedssid.crypt_bitfield"] != 0 and p["dot11.probedssid.crypt_bitfield"] != 0 else 0
# the probed SSID mobility fields are only present once set
print("%d %d %d %d %d" % (int(a["dot11.advertisedssid.dot11r_mobility"]), a["dot11.advertisedssid.dot11r_mobility_domain_id"],
        int(p.get("dot11.probedssid.dot11r_mobility", 0)), p.get("dot11.probedssid.dot11r_mobility_domain_id", 0), rsn))
EOF
)
    [ -n "$got" ] || got="invalid-json"

    want=$(expect "$sc")
    if [ "$got" = "$want" ]; then
        echo "ok   $sc: $got"
    else
        echo "FAIL $sc: got '$got', expected '$want' (advertised mobility, domain, probed mobility, domain, RSN)"
        fail=1
    fi
done

exit $fail
