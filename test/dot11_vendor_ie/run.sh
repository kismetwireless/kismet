#!/bin/bash
# Replay beacons with a vendor element (IE 221) too short for its decoder ahead of the RSN element
# through a Kismet build, and check every access point still gets its SSID record with the RSN
# encryption, i.e. the short element was skipped and the frame was not discarded as corrupt.
# Every JSON reply is parsed as strict UTF-8.
#
# Usage: test/dot11_vendor_ie/run.sh [kismet build dir]
# Needs python3, curl and ss; uses port $VENDOR_IE_TEST_PORT (2675 by default) on 127.0.0.1, and no
# remote capture port or log files, so it can run next to a Kismet server.  Work files go under
# $TMPDIR; set KEEP=1 to keep them.

HERE=$(cd "$(dirname "$0")" && pwd)
K=$(cd "${1:-$HERE/../..}" && pwd) || exit 1
PORT=${VENDOR_IE_TEST_PORT:-2675}

if ss -ltn 2>/dev/null | grep -q "[:.]$PORT " || curl -s -o /dev/null "http://127.0.0.1:$PORT/"; then
    echo "port $PORT is already in use; set VENDOR_IE_TEST_PORT to a free port"
    exit 1
fi

WORK=$(mktemp -d "${TMPDIR:-/tmp}/vendor-ie-test.XXXXXX") || exit 1
if [ -n "$KEEP" ]; then echo "work dir: $WORK"; else trap 'rm -rf "$WORK"' EXIT; fi

printf "httpd.bind_address=127.0.0.1\nhttpd.port=%s\nkismet.remote_capture.enabled=false\nlogging.enabled=false\nhttpd.username=vendortest\nhttpd.password=vendortest\nkismet.helpers.path=%s\n" \
    "$PORT" "$K" > "$WORK/override.conf"

mkdir -p "$WORK/home"
python3 -I "$HERE/vendor_pcaps.py" "$WORK/vendor.pcap" > "$WORK/aps.txt" || { echo "FAIL: no pcap"; exit 1; }

(cd "$K" && exec ./kismet -f "$K/conf/kismet.conf" --homedir "$WORK/home" --confdir "$K/conf" \
    --datadir "$K" --no-ncurses --override "$WORK/override.conf" -c "$WORK/vendor.pcap:type=pcapfile,realtime=false" \
    > "$WORK/kismet.log" 2>&1 < /dev/null) &
pid=$!

done_reading=0
for i in $(seq 1 240); do
    kill -0 $pid 2>/dev/null || break
    if grep -q "end of pcapfile reached" "$WORK/kismet.log"; then
        done_reading=1
        break
    fi
    sleep 0.5
done
if [ $done_reading = 0 ] || ! kill -0 $pid 2>/dev/null || ! curl -s -o /dev/null "http://127.0.0.1:$PORT/"; then
    echo "FAIL: Kismet did not start or read its source:"; tail -5 "$WORK/kismet.log"
    kill $pid 2>/dev/null; wait $pid 2>/dev/null; exit 1
fi
sleep 2

curl -s -u vendortest:vendortest -o "$WORK/devices.json" http://127.0.0.1:$PORT/devices/views/all/last-time/0/devices.json
kill $pid; wait $pid 2>/dev/null

python3 -I - "$WORK/aps.txt" "$WORK/devices.json" <<'EOF'
import json, sys

with open(sys.argv[2], "rb") as f:
    devs = json.loads(f.read().decode("utf-8", "strict"),
            parse_constant=lambda c: (_ for _ in ()).throw(ValueError(c)))
bymac = {d["kismet.device.base.macaddr"].lower(): d for d in devs}

def entries(m): return list(m.values()) if isinstance(m, dict) else m if isinstance(m, list) else []

fail = 0
for line in open(sys.argv[1]):
    mac, name, info = line.split()
    d = bymac.get(mac, {}).get("dot11.device", {})
    adv = entries(d.get("dot11.device.advertised_ssid_map"))
    errs = []
    if len(adv) != 1:
        errs.append("%d advertised SSID records" % len(adv))
    else:
        a = adv[0]
        if a.get("dot11.advertisedssid.ssid") != "vendor-" + name:
            errs.append("SSID %r" % a.get("dot11.advertisedssid.ssid"))
        if not a.get("dot11.advertisedssid.crypt_bitfield"):
            errs.append("RSN element after the vendor element not seen")
        if info != "-" and a.get("dot11.advertisedssid.beacon_info") != info:
            errs.append("beacon_info %r, expected %r" % (a.get("dot11.advertisedssid.beacon_info"), info))
    if errs:
        print("FAIL %s: %s" % (name, ", ".join(errs)))
        fail = 1
    else:
        print("ok   %s" % name)
sys.exit(fail)
EOF
