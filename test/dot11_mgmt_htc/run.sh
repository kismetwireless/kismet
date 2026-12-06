#!/bin/bash
# Replay management frames with and without the +HTC (Order) bit through a Kismet build: the
# HT Control field must not shift the fixed fields or elements, so both captures give the same
# SSIDs, beacon rate, encryption, BSS timestamp and alerts.  Then the +HTC frames cut at every
# length, which must not stop Kismet.  Last, 16 bit reason codes in disassociation and
# deauthentication frames must raise the invalid code alerts with the whole code, and reason 256
# must not confirm a WPS wps_monitor probe as reason 0 does.  Each capture runs in its own Kismet
# instance, since alerts are throttled by wall clock.
#
# Usage: test/dot11_mgmt_htc/run.sh [kismet build dir]
# Needs python3; uses port $HTC_TEST_PORT (2676 by default) on 127.0.0.1, and no remote capture
# port or log files, so it can run next to a Kismet server.

HERE=$(cd "$(dirname "$0")" && pwd)
K=$(cd "${1:-$HERE/../..}" && pwd)
PORT=${HTC_TEST_PORT:-2676}
WORK=$(mktemp -d) || { echo "mktemp failed"; exit 1; }
if [ -n "$KEEP" ]; then echo "work dir: $WORK"; else trap 'rm -rf "$WORK"' EXIT; fi

# GET a path; "packets" prints the frames read, "summary" what the test compares as JSON
api() {
    python3 -I - "$PORT" "$1" "$2" <<'EOF'
import base64, json, re, sys, urllib.request
port, path, what = sys.argv[1:4]
def get(p):
    req = urllib.request.Request("http://127.0.0.1:%s%s" % (port, p))
    req.add_header("Authorization", "Basic " + base64.b64encode(b"htctest:htctest").decode())
    return json.loads(urllib.request.urlopen(req, timeout=5).read().decode("utf-8", "strict"))
def values(m):
    if isinstance(m, dict):
        return list(m.values())
    return m if isinstance(m, list) else []
try:
    data = get(path)
    if what == "packets":
        print(sum(s.get("kismet.datasource.num_packets", 0) for s in data))
        sys.exit(0)
    if what == "reasons":
        alerts = get("/alerts/all_alerts.json")
        # the alert gives the code in hex; -1 for text that doesn't parse.  Only the reason code
        # AP: the WPS deauthentication with reason 256 is invalid too
        def code(text):
            m = re.search(r" code ([0-9a-f]+) from ", text)
            return int(m.group(1), 16) if m else -1
        def codes(header):
            return sorted(code(a["kismet.alert.text"]) for a in alerts if a["kismet.alert.header"] == header
                          and a["kismet.alert.transmitter_mac"] == "02:00:00:4D:48:21")
        out = {"deauth": codes("DEAUTHCODEINVALID"), "disassoc": codes("DISCONCODEINVALID"),
               "bcmwps": sorted(a["kismet.alert.transmitter_mac"] for a in alerts
                                if a["kismet.alert.header"] == "BCMWPSMONITOR"),
               "wpsprobe": sum(a["kismet.alert.header"] == "WPSFRAGPROBE" for a in alerts)}
        print(json.dumps(out, sort_keys=True))
        sys.exit(0)
    devs = {d["kismet.device.base.macaddr"]: d for d in data}
    out = {"devices": len(devs)}
    ap = devs.get("02:00:00:4D:48:01", {}).get("dot11.device", {})
    sta = devs.get("02:00:00:4D:48:10", {}).get("dot11.device", {})
    out["advertised"] = sorted([s.get("dot11.advertisedssid.ssid"), s.get("dot11.advertisedssid.beaconrate"),
        s.get("dot11.advertisedssid.channel"), s.get("dot11.advertisedssid.crypt_string")]
        for s in values(ap.get("dot11.device.advertised_ssid_map")))
    out["responded"] = sorted([s.get("dot11.advertisedssid.ssid"), s.get("dot11.advertisedssid.beaconrate"),
        s.get("dot11.advertisedssid.crypt_string")]
        for s in values(ap.get("dot11.device.responded_ssid_map")))
    out["bss_timestamp"] = ap.get("dot11.device.bss_timestamp")
    out["probed"] = sorted(s.get("dot11.probedssid.ssid") for s in values(sta.get("dot11.device.probed_ssid_map")))
    out["alerts"] = sorted({a["kismet.alert.header"] for a in get("/alerts/all_alerts.json")} -
                           {"GLOBALHTTPDUSER", "LOGDISABLED"})
    print(json.dumps(out, sort_keys=True))
except Exception:
    sys.exit(1)
EOF
}

if python3 -I -c 'import socket, sys; socket.create_connection(("127.0.0.1", int(sys.argv[1])), 1)' "$PORT" 2> /dev/null; then
    echo "port $PORT is already in use; set HTC_TEST_PORT"; exit 1
fi

# The reason code alerts are off by default; the HT Control field read as a reason is invalid.
# The reason capture raises several of each in one burst, so none may be throttled
printf "alerts.rate=DEAUTHCODEINVALID,100/min,100/sec\nalerts.rate=DISCONCODEINVALID,100/min,100/sec\n" > "$WORK/override.conf"
printf "alerts.rate=BCMWPSMONITOR,100/min,100/sec\nalerts.rate=WPSFRAGPROBE,100/min,100/sec\n" >> "$WORK/override.conf"
printf "httpd.bind_address=127.0.0.1\nhttpd.port=%s\nkismet.remote_capture.enabled=false\nlogging.enabled=false\nhttpd.username=htctest\nhttpd.password=htctest\nkismet.helpers.path=%s\n" \
    "$PORT" "$K" >> "$WORK/override.conf"

# replay <capture>: leaves the summary in $WORK/<capture>/summary.json
replay() {
    local cap=$1 frames pid i n done_=0
    mkdir -p "$WORK/$cap/home"
    frames=$(python3 -I "$HERE/htc_pcaps.py" "$cap" "$WORK/$cap") || { echo "FAIL $cap: no pcap"; return 1; }

    (cd "$K" && exec ./kismet -f "$K/conf/kismet.conf" --homedir "$WORK/$cap/home" --confdir "$K/conf" \
        --datadir "$K" --no-ncurses --override "$WORK/override.conf" \
        -c "$WORK/$cap/$cap.pcap:type=pcapfile,realtime=false" > "$WORK/$cap/kismet.log" 2>&1) &
    pid=$!

    for i in $(seq 1 60); do
        kill -0 $pid 2> /dev/null || break
        n=$(api /datasource/all_sources.json packets)
        [ -n "$n" ] && [ "$n" -ge "$frames" ] && { done_=1; break; }
        sleep 1
    done
    if [ $done_ = 0 ]; then
        echo "FAIL $cap: Kismet did not replay the pcap:"; tail -5 "$WORK/$cap/kismet.log"
        kill $pid 2> /dev/null; wait $pid 2> /dev/null; return 1
    fi
    sleep 2

    if [ "$cap" = reason ]; then
        api /devices/views/all/devices.json reasons > "$WORK/$cap/summary.json"
    else
        api /devices/views/all/devices.json summary > "$WORK/$cap/summary.json"
    fi
    local rc=$?
    kill -0 $pid 2> /dev/null || { echo "FAIL $cap: Kismet exited"; rc=1; }
    kill $pid 2> /dev/null; wait $pid 2> /dev/null
    # the pcapfile helper reports the server going away as FATAL; anything else fails
    if grep -v "FATAL: Remote side closed read pipe" "$WORK/$cap/kismet.log" | grep -q "Uncaught exception\|FATAL"; then
        echo "FAIL $cap: $(grep -v "FATAL: Remote side closed read pipe" "$WORK/$cap/kismet.log" | \
            grep -m1 "Uncaught exception\|FATAL")"; rc=1
    fi
    [ $rc = 0 ] || { echo "FAIL $cap: no summary"; return 1; }
    echo "     $cap: $(cat "$WORK/$cap/summary.json")"
}

fail=0
replay plain || fail=1
replay htc || fail=1
replay sweep || fail=1
replay reason || fail=1

python3 -I - "$WORK" <<'EOF' || fail=1
import json, sys
w = sys.argv[1]
try:
    plain = json.load(open(w + "/plain/summary.json"))
    htc = json.load(open(w + "/htc/summary.json"))
    sweep = json.load(open(w + "/sweep/summary.json"))
    reason = json.load(open(w + "/reason/summary.json"))
except Exception as e:
    print("FAIL summaries: %s" % e); sys.exit(1)
bad = 0
def check(what, ok):
    global bad
    print("%s %s" % ("ok  " if ok else "FAIL", what))
    bad |= not ok
for cap, s in (("plain", plain), ("htc", htc)):
    check(cap + " advertised SSID, channel, WPA2",
          len(s["advertised"]) == 1 and s["advertised"][0][0] == "kt-htc-beacon" and
          s["advertised"][0][2] == "6" and "WPA2" in (s["advertised"][0][3] or ""))
    check(cap + " responded SSID", [r[0] for r in s["responded"]] == ["kt-htc-beacon"])
    check(cap + " probed SSIDs", s["probed"] == ["kt-htc-assoc", "kt-htc-probe", "kt-htc-reassoc"])
    check(cap + " alerts", s["alerts"] == ["BCOM11KCHAN"])
check("htc matches plain", htc == plain)
check("sweep produced devices", sweep["devices"] > 0)
# 7 and 45 are defined; each code is sent with and without the HT Control field
invalid = [46, 46, 256, 256, 263, 263, 300, 300]
check("invalid deauthentication codes %s" % reason["deauth"], reason["deauth"] == invalid)
check("invalid disassociation codes %s" % reason["disassoc"], reason["disassoc"] == invalid)
check("WPS probes seen", reason["wpsprobe"] == 2)
check("only reason 0 confirms wps_monitor %s" % reason["bcmwps"], reason["bcmwps"] == ["02:00:00:4D:48:23"])
sys.exit(bad)
EOF

[ $fail = 0 ] && echo "PASS" || echo "FAIL"
exit $fail
