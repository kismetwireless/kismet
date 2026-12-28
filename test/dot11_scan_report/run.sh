#!/bin/bash
# Wi-Fi scan reports (phone / wpa_supplicant scan results) type only devices frames haven't:
# replay an AP's and an IBSS network's beacons, then post scan reports for them and for new
# BSSIDs, and check each device's type and that no ADHOCCONFLICT alert was raised.  Every JSON
# reply is parsed as strict UTF-8.
#
# Usage: test/dot11_scan_report/run.sh [kismet build dir] [scenario...]
# Needs python3, curl and ss; uses port $SCAN_TEST_PORT (2752 by default) on 127.0.0.1, and no
# remote capture port or log files, so it can run next to a Kismet server.  Work files go under
# $TMPDIR; set KEEP=1 to keep them.

HERE=$(cd "$(dirname "$0")" && pwd)
K=$(cd "${1:-$HERE/../..}" && pwd) || exit 1
shift
PORT=${SCAN_TEST_PORT:-2752}

port_busy() {
    ss -ltn 2>/dev/null | grep -q "[:.]$PORT " || curl -s -o /dev/null "http://127.0.0.1:$PORT/"
}

if port_busy; then
    echo "port $PORT is already in use; set SCAN_TEST_PORT to a free port"
    exit 1
fi

WORK=$(mktemp -d "${TMPDIR:-/tmp}/scan-test.XXXXXX") || exit 1
if [ -n "$KEEP" ]; then echo "work dir: $WORK"; else trap 'rm -rf "$WORK"' EXIT; fi

AP=02:00:00:00:57:01
IBSS=02:00:00:00:57:02
NEW1=02:00:00:00:57:11
NEW2=02:00:00:00:57:12
NEW3=02:00:00:00:57:13
SF=02:00:00:00:57:21     # reported as IBSS before its own ESS beacons (late.pcap) are seen

# Reports posted in order, one per request: bssid capabilities ("-" for none)
reports() {
    case "$1" in
        typed)      echo "$AP [IBSS] $IBSS [WPA2-PSK-CCMP][ESS]" ;;
        new)        echo "$NEW1 [IBSS] $NEW2 [WPA2-PSK-CCMP][ESS] $NEW3 - $NEW1 [ESS]" ;;
        scanfirst)  echo "$SF [IBSS]" ;;
    esac
}

# Expected types at the end: bssid=type[=basic_type_set]
expect() {
    case "$1" in
        typed)      echo "$AP=Wi-Fi_AP $IBSS=Wi-Fi_Ad-Hoc" ;;
        new)        echo "$NEW1=Wi-Fi_Ad-Hoc $NEW2=Wi-Fi_AP $NEW3=Wi-Fi_AP" ;;
        scanfirst)  echo "$SF=Wi-Fi_AP=1" ;;  # the beacons undo the report's peer bit
    esac
}
ORDER="typed new scanfirst"

fail=0
for sc in ${@:-$ORDER}; do
    mkdir -p "$WORK/$sc/home"

    python3 -I - "$WORK/$sc" "$AP" "$IBSS" "$SF" <<'EOF' || { echo "$sc: no pcap"; fail=1; continue; }
import struct, sys
mac = lambda m: bytes.fromhex(m.replace(":", ""))
out, ap, ibss, sf = sys.argv[1], mac(sys.argv[2]), mac(sys.argv[3]), mac(sys.argv[4])
member = bytes.fromhex("060000005721")
RATES = b"\x01\x08\x82\x84\x8b\x96\x0c\x12\x18\x24"
def beacon(seq, sender, bssid, cap, ssid):
    return struct.pack("<BBH", 0x80, 0, 0) + b"\xff" * 6 + sender + bssid + struct.pack("<H", seq << 4) + \
        struct.pack("<QHH", 1000 + seq, 100, cap) + b"\x00" + bytes([len(ssid)]) + ssid + RATES + b"\x03\x01\x06"
def write(path, frames):
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 105))
        for i, d in enumerate(frames):
            f.write(struct.pack("<IIII", 1_790_000_000 + i // 10, (i % 10) * 100_000, len(d), len(d)) + d)
frames = []
for i in range(20):
    frames.append(beacon(i, ap, ap, 0x0001, b"scan-test-ap"))
    frames.append(beacon(i, member, ibss, 0x0002, b"scan-test-ibss"))
write(out + "/frames.pcap", frames)
write(out + "/late.pcap", [beacon(i, sf, sf, 0x0001, b"scan-test-first") for i in range(20)])
EOF

    printf "alerts.rate.adhocconflict.limit=1000/min\nalerts.rate.adhocconflict.burst=100/sec\nhttpd.bind_address=127.0.0.1\nhttpd.port=%s\nkismet.remote_capture.enabled=false\nlogging.enabled=false\nhttpd.username=sctest\nhttpd.password=sctest\nkismet.helpers.path=%s\n" \
        "$PORT" "$K" > "$WORK/$sc/override.conf"

    (cd "$K" && KISMET_LOCK_ORDER_ABORT=1 exec ./kismet -f "$K/conf/kismet.conf" --homedir "$WORK/$sc/home" \
        --confdir "$K/conf" --datadir "$K" --no-ncurses --override "$WORK/$sc/override.conf" \
        -c "$WORK/$sc/frames.pcap:type=pcapfile,realtime=false" \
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
    if [ $done_reading = 0 ] || ! kill -0 $pid 2>/dev/null || ! curl -s -o /dev/null "http://127.0.0.1:$PORT/"; then
        echo "FAIL $sc: Kismet did not start or read its source:"; tail -5 "$WORK/$sc/kismet.log"
        kill $pid 2>/dev/null; wait $pid 2>/dev/null; fail=1; continue
    fi
    sleep 1

    n=0; post_bad=""
    set -- $(reports "$sc")
    while [ $# -ge 2 ]; do
        n=$((n + 1))
        python3 -I - "$WORK/$sc/report-$n.json" "$1" "$2" <<'EOF'
import json, sys
out, bssid, caps = sys.argv[1:4]
r = {"bssid": bssid, "ssid": "scan-test-report", "signal": -50, "freqkhz": 2437000, "channel": "6"}
if caps != "-":
    r["capabilities"] = caps
with open(out, "w") as f:
    json.dump({"source_uuid": "5ca7e570-0000-0000-0000-000000000001", "source_name": "scan-test", "reports": [r]}, f)
EOF
        code=$(curl -s -u sctest:sctest -o "$WORK/$sc/post-$n.json" -w '%{http_code}' -H 'Content-Type: application/json' \
            --data-binary @"$WORK/$sc/report-$n.json" "http://127.0.0.1:$PORT/phy/phy80211/scan/scan_report.cmd")
        [ "$code" = 200 ] || post_bad="$post_bad post$n:$code"
        sleep 1
        shift 2
    done

    # Frames after the reports: a second pcapfile source
    if [ "$sc" = scanfirst ]; then
        curl -s -u sctest:sctest -o "$WORK/$sc/add.json" \
            --data-urlencode "json={\"definition\": \"$WORK/$sc/late.pcap:type=pcapfile,realtime=false\"}" \
            "http://127.0.0.1:$PORT/datasource/add_source.cmd"
        for i in $(seq 1 120); do
            [ "$(grep -c "end of pcapfile reached" "$WORK/$sc/kismet.log")" -ge 2 ] && break
            sleep 0.5
        done
        [ "$(grep -c "end of pcapfile reached" "$WORK/$sc/kismet.log")" -ge 2 ] || post_bad="$post_bad late-source"
        sleep 1
    fi

    curl -s -u sctest:sctest -o "$WORK/$sc/alerts.json" http://127.0.0.1:$PORT/alerts/all_alerts.json
    for kv in $(expect "$sc"); do
        mac=${kv%%=*}
        curl -s -u sctest:sctest -o "$WORK/$sc/dev-$mac.json" "http://127.0.0.1:$PORT/devices/by-mac/$mac/devices.json"
    done
    kill $pid; wait $pid 2>/dev/null

    got=$(python3 -I - "$WORK/$sc" "$n" $(expect "$sc") <<'EOF'
import json, sys
def load(p):
    with open(p, "rb") as f:
        return json.loads(f.read().decode("utf-8", "strict"),
                parse_constant=lambda c: (_ for _ in ()).throw(ValueError(c)))
d, n, want = sys.argv[1], int(sys.argv[2]), sys.argv[3:]
bad = []
for i in range(1, n + 1):
    if load("%s/post-%d.json" % (d, i)).get("success") is not True:
        bad.append("post%d" % i)
if any(a["kismet.alert.header"] == "ADHOCCONFLICT" for a in load(d + "/alerts.json")):
    bad.append("adhocconflict")
for kv in want:
    mac, t, *basic = kv.split("=")
    devs = load("%s/dev-%s.json" % (d, mac))
    if len(devs) != 1:
        bad.append("%s:missing" % mac)
    elif devs[0]["kismet.device.base.type"] != t.replace("_", " "):
        bad.append("%s:%s" % (mac, devs[0]["kismet.device.base.type"].replace(" ", "_")))
    elif basic and devs[0]["kismet.device.base.basic_type_set"] != int(basic[0]):
        bad.append("%s:basic=%d" % (mac, devs[0]["kismet.device.base.basic_type_set"]))
print(",".join(bad) or "-")
EOF
)
    [ -n "$got" ] || got="invalid-json"
    if [ "$got" = "-" ] && [ -z "$post_bad" ]; then
        echo "ok   $sc: $n reports"
    else
        echo "FAIL $sc: $got$post_bad"
        fail=1
    fi
done

exit $fail
