#!/bin/bash
# The apspoof, ssidcanary and uav.match regexes from the config run under the regex limits.
# A pcapfile replay of ordinary beacons, then N beacons from new BSSIDs with an SSID that
# backtracking patterns can't match quickly, then ordinary beacons again; the config holds a
# costly pattern of each kind and ordinary ones.  Checks that every beacon is processed within
# MAX_S seconds, the ordinary rules still raise APSPOOF and SSIDCANARY for the ordinary beacons
# only and mark the ordinary UAVs only, one skip line per kind is logged with no SSID in it,
# and the server answers afterwards.  Every reply is strict JSON.
#
# Usage: test/regex_config/run.sh [kismet build dir]
# N=count of crafted beacons (3000), MAX_S=processing bound (20), KEEP=1 keeps the work dir.
# Needs python3, curl and ss; uses port $REGEX_CONFIG_TEST_PORT (2744 by default) on 127.0.0.1.

HERE=$(cd "$(dirname "$0")" && pwd)
K=$(cd "${1:-$HERE/../..}" && pwd) || exit 1
PORT=${REGEX_CONFIG_TEST_PORT:-2744}
URL=http://127.0.0.1:$PORT
N=${N:-3000}
MAX_S=${MAX_S:-20}

for b in kismet kismet_cap_pcapfile; do
    [ -x "$K/$b" ] || { echo "FAIL $K/$b not built"; exit 1; }
done

if ss -ltn 2>/dev/null | grep -q "[:.]$PORT " || curl -s -o /dev/null -m 2 "$URL/"; then
    echo "FAIL: port $PORT is already in use; set REGEX_CONFIG_TEST_PORT to a free port"
    exit 1
fi

WORK=$(mktemp -d "${TMPDIR:-/tmp}/regex-config-test.XXXXXX") || { echo "FAIL: mktemp"; exit 1; }
if [ -n "$KEEP" ]; then echo "work dir: $WORK"; else trap 'rm -rf "$WORK"' EXIT; fi

# Locally administered BSSIDs and generic SSIDs only
python3 -I - "$WORK/beacons.pcap" "$N" <<'EOF' || { echo "FAIL: no pcap"; exit 1; }
import struct, sys

def beacon(mac, ssid):
    return (b"\x80\x00\x00\x00" + b"\xff" * 6 + mac + mac + b"\x00\x00" + b"\x00" * 8 +
            b"\x64\x00\x01\x04" + bytes([0, len(ssid)]) + ssid + b"\x01\x04\x82\x84\x8b\x96" +
            b"\x03\x01\x06")

def ordinary(base, drone):
    return [(bytes([0x02, 0, 0, 0, 0x4e, base + 1]), b"corp-net"),
            (bytes([0x02, 0, 0, 0, 0x4e, base + 2]), b"canary-ssid"),
            (bytes([0x02, 0, 0, 0, 0x4e, base + 3]), drone)] + \
           [(bytes([0x02, 0, 0, 0, 0x4e, base + 4 + i]), b"plain-%d" % (base + i)) for i in range(5)]

n = int(sys.argv[2])
frames = ordinary(0, b"testdrone-01")
frames += [(bytes([0x02, 0, 1, 0, i >> 8, i & 0xff]), b"a" * 31 + b"!") for i in range(n)]
frames += ordinary(0x10, b"testdrone-02")

with open(sys.argv[1], "wb") as f:
    f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 105))
    for i, (mac, ssid) in enumerate(frames):
        fr = beacon(mac, ssid)
        f.write(struct.pack("<IIII", 1700000000 + i // 1000, (i % 1000) * 1000, len(fr), len(fr)) + fr)
EOF

mkdir -p "$WORK/home"
# Scenario keys first: the first copy of a key in an override wins
cat > "$WORK/override.conf" <<EOF
alerts.apspoof.rule=Corp:ssid="^corp-net\$",validmacs="02:00:00:00:00:01"
alerts.apspoof.rule=Costly:ssid="^(a|aa)+\$",validmacs="02:00:00:00:00:01"
alerts.ssidcanary.rule=Canary:ssid="^canary-ssid\$"
alerts.ssidcanary.rule=CostlyCanary:ssid="^(a+)+\$"
uav.match=testuav:name="TestUAV",ssid="^testdrone-.*"
uav.match=costlyuav:name="CostlyUAV",ssid="^(a|a)+\$"
alerts.rate.apspoof.limit=100/min
alerts.rate.apspoof.burst=100/sec
alerts.rate.ssidcanary.limit=100/min
alerts.rate.ssidcanary.burst=100/sec
httpd.bind_address=127.0.0.1
httpd.port=$PORT
kismet.remote_capture.enabled=false
kismet.helpers.path=$K
logging.enabled=false
EOF

start=$(date +%s.%N)
(cd "$K" && KISMET_LOCK_ORDER_ABORT=1 exec ./kismet \
    -f "$K/conf/kismet.conf" --homedir "$WORK/home" --confdir "$K/conf" --datadir "$K" --no-ncurses \
    --override "$WORK/override.conf" -c "$WORK/beacons.pcap:type=pcapfile,realtime=false" \
    > "$WORK/kismet.log" 2>&1 < /dev/null) &
pid=$!

stop() {
    [ -n "$pid" ] || return
    kill $pid 2>/dev/null
    for i in $(seq 1 60); do kill -0 $pid 2>/dev/null || break; sleep 0.5; done
    kill -0 $pid 2>/dev/null && { kill -KILL $pid; echo "FAIL: Kismet did not stop"; fail=1; }
    wait $pid 2>/dev/null
    pid=
}

up=0
for i in $(seq 1 60); do
    kill -0 $pid 2>/dev/null || break
    curl -s -o /dev/null "$URL/session/check_setup_ok" && { up=1; break; }
    sleep 0.5
done
if [ $up = 0 ]; then
    echo "FAIL: Kismet did not start:"; tail -5 "$WORK/kismet.log"; stop; exit 1
fi

fail=0
curl -s -o /dev/null -X POST --data-urlencode username=regexcfg --data-urlencode password=regexcfg \
    "$URL/session/set_password"

python3 -I - "$URL" "$pid" "$N" "$MAX_S" "$start" "$WORK/kismet.log" <<'EOF'
import base64, json, os, sys, time, urllib.error, urllib.parse, urllib.request

url, pid, n, max_s, start = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), float(sys.argv[4]), float(sys.argv[5])
log = sys.argv[6]
auth = "Basic " + base64.b64encode(b"regexcfg:regexcfg").decode()
fails = 0

def alive():
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False

def strict_json(raw):
    return json.loads(raw.decode("utf-8", "strict"),
                      parse_constant=lambda c: (_ for _ in ()).throw(ValueError(c)))

def post(path, body, timeout=30):
    data = urllib.parse.urlencode({"json": json.dumps(body)}).encode()
    req = urllib.request.Request(url + path, data=data, headers={"Authorization": auth})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, strict_json(r.read())
    except urllib.error.HTTPError as e:
        return e.code, None
    except ValueError as e:
        print("FAIL %s: invalid JSON: %s" % (path, e))
        sys.exit(1)
    except Exception as e:
        return 0, None

def get(path, timeout=30):
    req = urllib.request.Request(url + path, headers={"Authorization": auth})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, strict_json(r.read())
    except urllib.error.HTTPError as e:
        return e.code, None
    except ValueError as e:
        print("FAIL %s: invalid JSON: %s" % (path, e))
        sys.exit(1)
    except Exception as e:
        return 0, None

def bad(label, why):
    global fails
    print("FAIL %s: %s" % (label, why))
    fails += 1

MAC = "kismet.device.base.macaddr"
want_devices = n + 16
last = "02:00:00:00:4E:18"

# Every beacon processed: all the devices, the last ordinary one included
deadline = start + max(max_s, 1) * 20
seen = 0
while time.time() < deadline:
    if not alive():
        print("FAIL: the server died")
        sys.exit(1)
    st, devs = post("/devices/last-time/0/devices.json", {"fields": [MAC]}, timeout=60)
    if st == 200 and devs is not None:
        macs = {d[MAC] for d in devs}
        seen = len(macs)
        if seen >= want_devices and last in macs:
            break
    time.sleep(0.5)
took = time.time() - start
print("processed %d of %d devices in %.1f s" % (seen, want_devices, took))
if seen < want_devices:
    bad("processing", "only %d of %d devices" % (seen, want_devices))
elif took > max_s:
    bad("processing", "took %.1f s, over %.0f s" % (took, max_s))
else:
    print("ok   every beacon processed in %.1f s (bound %.0f s)" % (took, max_s))

# Ordinary rules still alert, for the ordinary beacons only
st, alerts = get("/alerts/all_alerts.json")
if st != 200 or not isinstance(alerts, list):
    bad("alerts", "answered %d" % st)
    alerts = []
for header, want in (("APSPOOF", {"02:00:00:00:4E:01", "02:00:00:00:4E:11"}),
                     ("SSIDCANARY", {"02:00:00:00:4E:02", "02:00:00:00:4E:12"})):
    got = {a["kismet.alert.source_mac"] for a in alerts if a["kismet.alert.header"] == header}
    texts = [a["kismet.alert.text"] for a in alerts if a["kismet.alert.header"] == header]
    if got != want:
        bad(header, "sources %s, wanted %s" % (sorted(got), sorted(want)))
    elif any("Costly" in t or "aaaa" in t for t in texts):
        bad(header, "an alert for a costly rule: %r" % texts)
    else:
        print("ok   %s for the ordinary beacons only (%d alerts)" % (header, len(texts)))

# The ordinary UAV rule marks the ordinary drones only
st, devs = post("/devices/last-time/0/devices.json", {"fields": [MAC, "uav.device"]}, timeout=60)
uavs = {}
if st == 200 and devs is not None:
    uavs = {d[MAC]: d["uav.device"] for d in devs if isinstance(d.get("uav.device"), dict)}
want = {"02:00:00:00:4E:03", "02:00:00:00:4E:13"}
if set(uavs) != want:
    bad("uav.match", "UAV records on %s, wanted %s" % (sorted(uavs), sorted(want)))
elif any(u.get("uav.manufacturer") != "TestUAV" for u in uavs.values()):
    bad("uav.match", "manufacturers %r" % [u.get("uav.manufacturer") for u in uavs.values()])
else:
    print("ok   uav.match marks the ordinary drones only")

# Wait for the skip lines (the timer runs every 10 s); they're checked in the log after stop,
# since the message history keeps only the last 50 messages
kinds = ("ERROR: alerts.apspoof.rule: ", "ERROR: alerts.ssidcanary.rule: ", "ERROR: uav.match: ")
deadline = time.time() + 30
while time.time() < deadline:
    with open(log, "r", errors="replace") as f:
        text = f.read()
    if all(k in text for k in kinds):
        break
    time.sleep(1)

st, _ = get("/system/status.json")
if st != 200 or not alive():
    bad("status", "answered %d" % st)
else:
    print("ok   the server answers afterwards")

sys.exit(1 if fails else 0)
EOF
[ $? = 0 ] || fail=1

stop

# One skip line per kind, at error level, with no SSID in it
for k in alerts.apspoof.rule alerts.ssidcanary.rule uav.match; do
    lines=$(grep -F "ERROR: $k: " "$WORK/kismet.log" | grep -F "hit the regex limits")
    count=$(printf '%s' "$lines" | grep -c .)
    if [ "$count" != 1 ]; then
        echo "FAIL skip line $k: $count lines"; fail=1
    elif printf '%s' "$lines" | grep -q aaaa; then
        echo "FAIL skip line $k: holds the SSID: $lines"; fail=1
    else
        echo "ok   skip line: $lines"
    fi
done

if grep -v "Remote side closed read pipe" "$WORK/kismet.log" | grep -E "FATAL|lock order|Uncaught"; then
    echo "FAIL: errors in the server output"; fail=1
fi

[ $fail = 0 ] && echo "PASS" || echo "FAILED"
exit $fail
