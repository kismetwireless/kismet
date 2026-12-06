#!/bin/bash
# Replay EAPOL message 1 frames with PMKID KDEs of good and bad lengths through a Kismet build and
# check which access points keep a PMKID packet, and that the PMKID pcap holds the good PMKID.
# Every JSON reply is parsed as strict UTF-8.
#
# Usage: test/dot11_pmkid/run.sh [kismet build dir]
# Needs python3, curl and ss; uses port $PMKID_TEST_PORT (2618 by default) on 127.0.0.1, and no
# remote capture port or log files, so it can run next to a Kismet server.  Work files go under
# $TMPDIR; set KEEP=1 to keep them.

HERE=$(cd "$(dirname "$0")" && pwd)
K=$(cd "${1:-$HERE/../..}" && pwd) || exit 1
PORT=${PMKID_TEST_PORT:-2618}

if ss -ltn 2>/dev/null | grep -q "[:.]$PORT " || curl -s -o /dev/null "http://127.0.0.1:$PORT/"; then
    echo "port $PORT is already in use; set PMKID_TEST_PORT to a free port"
    exit 1
fi

WORK=$(mktemp -d "${TMPDIR:-/tmp}/pmkid-test.XXXXXX") || exit 1
if [ -n "$KEEP" ]; then echo "work dir: $WORK"; else trap 'rm -rf "$WORK"' EXIT; fi

printf "httpd.bind_address=127.0.0.1\nhttpd.port=%s\nkismet.remote_capture.enabled=false\nlogging.enabled=false\nhttpd.username=pmkidtest\nhttpd.password=pmkidtest\nkismet.helpers.path=%s\n" \
    "$PORT" "$K" > "$WORK/override.conf"

mkdir -p "$WORK/home" "$WORK/pcap"
python3 -I "$HERE/pmkid_pcaps.py" "$WORK/pmkid.pcap" > "$WORK/aps.txt" || { echo "FAIL: no pcap"; exit 1; }

(cd "$K" && exec ./kismet -f "$K/conf/kismet.conf" --homedir "$WORK/home" --confdir "$K/conf" \
    --datadir "$K" --no-ncurses --override "$WORK/override.conf" -c "$WORK/pmkid.pcap:type=pcapfile,realtime=false" \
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

curl -s -u pmkidtest:pmkidtest -o "$WORK/devices.json" http://127.0.0.1:$PORT/devices/views/all/last-time/0/devices.json
python3 -I - "$WORK/devices.json" "$WORK/aps.txt" > "$WORK/keys.txt" <<'EOF'
import json, sys
with open(sys.argv[1], "rb") as f:
    devs = json.loads(f.read().decode("utf-8", "strict"),
            parse_constant=lambda c: (_ for _ in ()).throw(ValueError(c)))
keys = {d["kismet.device.base.macaddr"].lower(): d["kismet.device.base.key"] for d in devs}
for line in open(sys.argv[2]):
    mac, name = line.split()
    print(name, keys.get(mac, "-"))
EOF
while read -r name key; do
    [ "$key" = "-" ] && continue
    curl -s -u pmkidtest:pmkidtest -o "$WORK/pcap/$name.pcap" -w "%{http_code}\n" \
        "http://127.0.0.1:$PORT/phy/phy80211/by-key/$key/pcap/handshake-pmkid.pcap" >"$WORK/pcap/$name.code"
done < "$WORK/keys.txt"
kill $pid; wait $pid 2>/dev/null

python3 -I - "$WORK/aps.txt" "$WORK/devices.json" "$WORK/pcap" <<'EOF'
import json, os, struct, sys

GOOD = bytes(range(0xa0, 0xb0))
WANT = {"valid": True, "empty": False, "short1": False, "short15": False, "long17": False,
        "long32": False, "truncated": False, "short_then_valid": True, "long_then_valid": True}

with open(sys.argv[2], "rb") as f:
    devs = json.loads(f.read().decode("utf-8", "strict"),
            parse_constant=lambda c: (_ for _ in ()).throw(ValueError(c)))
bymac = {d["kismet.device.base.macaddr"].lower(): d for d in devs}

def pcap_frames(path):
    data = open(path, "rb").read() if os.path.exists(path) else b""
    if len(data) < 24 or struct.unpack("<I", data[:4])[0] != 0xa1b2c3d4:
        return None
    out, pos = [], 24
    while pos + 16 <= len(data):
        incl = struct.unpack("<IIII", data[pos:pos + 16])[2]
        out.append(data[pos + 16:pos + 16 + incl])
        pos += 16 + incl
    return out

fail = 0
for line in open(sys.argv[1]):
    mac, name = line.split()
    d = bymac.get(mac)
    if d is None or "dot11.device" not in d:
        print("FAIL %s: no device %s" % (name, mac))
        fail = 1
        continue
    present = bool(d["dot11.device"].get("dot11.device.pmkid_packet"))
    frames = pcap_frames(os.path.join(sys.argv[3], name + ".pcap"))
    errs = []
    if present != WANT[name]:
        errs.append("pmkid packet %s" % ("missing" if WANT[name] else "kept"))
    if WANT[name] and (not frames or len(frames) != 1 or not frames[0].endswith(b"\x00\x0f\xac\x04" + GOOD)):
        errs.append("pmkid pcap does not hold the good PMKID (%s frames)" % (len(frames) if frames is not None else "no"))
    if errs:
        print("FAIL %s: %s" % (name, ", ".join(errs)))
        fail = 1
    else:
        print("ok   %s: pmkid packet %s" % (name, "kept" if present else "none"))
sys.exit(fail)
EOF
