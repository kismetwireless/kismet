#!/bin/bash
# Replay beacons with standard, Wi-Fi Alliance, vendor and unassigned RSN / WPA1 suites through a
# Kismet build and check the crypt bits of each advertised SSID and the encryption change alert.
# Every JSON reply is parsed as strict UTF-8.
#
# Usage: test/dot11_rsn_suites/run.sh [kismet build dir]
# Needs python3, curl and ss; uses port $RSN_TEST_PORT (2617 by default) on 127.0.0.1, and no
# remote capture port or log files, so it can run next to a Kismet server.  Work files go under
# $TMPDIR; set KEEP=1 to keep them.

HERE=$(cd "$(dirname "$0")" && pwd)
K=$(cd "${1:-$HERE/../..}" && pwd) || exit 1
PORT=${RSN_TEST_PORT:-2617}

if ss -ltn 2>/dev/null | grep -q "[:.]$PORT " || curl -s -o /dev/null "http://127.0.0.1:$PORT/"; then
    echo "port $PORT is already in use; set RSN_TEST_PORT to a free port"
    exit 1
fi

WORK=$(mktemp -d "${TMPDIR:-/tmp}/rsn-suites-test.XXXXXX") || exit 1
if [ -n "$KEEP" ]; then echo "work dir: $WORK"; else trap 'rm -rf "$WORK"' EXIT; fi

printf "httpd.bind_address=127.0.0.1\nhttpd.port=%s\nkismet.remote_capture.enabled=false\nlogging.enabled=false\nhttpd.username=rsntest\nhttpd.password=rsntest\nkismet.helpers.path=%s\n" \
    "$PORT" "$K" > "$WORK/override.conf"

mkdir -p "$WORK/home"
python3 -I "$HERE/rsn_pcaps.py" "$WORK/rsn.pcap" > "$WORK/aps.txt" || { echo "FAIL: no pcap"; exit 1; }

(cd "$K" && exec ./kismet -f "$K/conf/kismet.conf" --homedir "$WORK/home" --confdir "$K/conf" \
    --datadir "$K" --no-ncurses --override "$WORK/override.conf" -c "$WORK/rsn.pcap:type=pcapfile,realtime=false" \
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

curl -s -u rsntest:rsntest -o "$WORK/devices.json" http://127.0.0.1:$PORT/devices/views/all/last-time/0/devices.json
curl -s -u rsntest:rsntest -o "$WORK/alerts.json" http://127.0.0.1:$PORT/alerts/all_alerts.json
kill $pid; wait $pid 2>/dev/null

python3 -I - "$WORK/aps.txt" "$WORK/devices.json" "$WORK/alerts.json" <<'EOF'
import json, sys

def strict(path):
    with open(path, "rb") as f:
        return json.loads(f.read().decode("utf-8", "strict"),
                parse_constant=lambda c: (_ for _ in ()).throw(ValueError(c)))

BITS = {
    "wpa": 1 << 1, "wpa1": 1 << 2, "wpa2": 1 << 3, "wpa3": 1 << 4, "unknown_suite": 1 << 5,
    "group_tkip": 1 << 9, "group_ccmp": 1 << 10, "pairwise_tkip": 1 << 25, "pairwise_ccmp": 1 << 26,
    "akm_1x": 1 << 37, "akm_psk": 1 << 38, "akm_1x_ft": 1 << 39, "akm_sae": 1 << 44,
}
LEGACY_WPA = 1 << 6
LEGACY_BITS = {"sae": 1 << 16, "unknown_protected": 1 << 24}

# name: (bits that must be set, bits that must be clear)
EXPECT = {
    "std":             ("wpa wpa2 group_ccmp pairwise_ccmp akm_psk", "unknown_suite"),
    "vendor_pairwise": ("wpa group_ccmp akm_psk unknown_suite", "pairwise_ccmp"),
    "vendor_group":    ("wpa wpa2 pairwise_ccmp akm_psk unknown_suite", "group_ccmp"),
    "vendor_akm":      ("wpa wpa2 group_ccmp pairwise_ccmp unknown_suite", "akm_psk akm_1x"),
    "unknown_cipher":  ("wpa group_ccmp akm_psk unknown_suite", "pairwise_ccmp"),
    "unknown_akm":     ("wpa wpa2 group_ccmp pairwise_ccmp unknown_suite", "akm_psk akm_1x"),
    "wfa_osen":        ("wpa akm_1x", "unknown_suite akm_psk"),
    "wfa_dpp":         ("wpa wpa3", "unknown_suite akm_psk akm_1x"),
    "sae_ext_key":     ("wpa wpa3 akm_sae", "unknown_suite"),
    "ft_1x_sha384":    ("wpa wpa2 akm_1x_ft", "unknown_suite akm_psk"),
    "1x_sha384":       ("wpa wpa2 akm_1x", "unknown_suite akm_psk"),
    "all_unknown":     ("wpa unknown_suite", "group_ccmp pairwise_ccmp akm_psk akm_1x"),
    "wpa1":            ("wpa wpa1 group_tkip pairwise_tkip akm_psk", "unknown_suite"),
    "wpa1_foreign":    ("wpa wpa1 unknown_suite", "group_tkip pairwise_tkip akm_psk"),
    "flap_unknown":    ("wpa akm_psk", ""),
    "flap_known":      ("wpa", ""),
}
ALERTS = {"flap_unknown": False, "flap_known": True}
# legacy crypt_set bits that must be set (flap_known ends on its SAE beacon)
LEGACY = {"sae_ext_key": "sae", "flap_known": "sae", "all_unknown": "unknown_protected",
          "vendor_akm": "unknown_protected"}

aps = dict(line.split()[::-1] for line in open(sys.argv[1]))
devs = strict(sys.argv[2])
alerts = strict(sys.argv[3])

def adv_record(mac):
    d = [v for v in devs if v["kismet.device.base.macaddr"].lower() == mac and "dot11.device" in v]
    if len(d) != 1:
        return None
    m = d[0]["dot11.device"].get("dot11.device.advertised_ssid_map")
    recs = list(m.values()) if isinstance(m, dict) else m if isinstance(m, list) else []
    return recs[0] if len(recs) == 1 else None

alerted = set()
for a in alerts:
    if a["kismet.alert.header"] == "ADVCRYPTCHANGE":
        for f in ("kismet.alert.transmitter_mac", "kismet.alert.source_mac", "kismet.alert.other_mac"):
            alerted.add(a.get(f, "").lower())

fail = 0
for name, (want_set, want_clear) in EXPECT.items():
    mac = aps[name]
    rec = adv_record(mac)
    if rec is None:
        print("FAIL %s: no single advertised SSID for %s" % (name, mac))
        fail = 1
        continue
    bits = rec["dot11.advertisedssid.crypt_bitfield"]
    errs = ["%s not set" % b for b in want_set.split() if not bits & BITS[b]]
    errs += ["%s set" % b for b in want_clear.split() if bits & BITS[b]]
    if name in ALERTS and (mac in alerted) != ALERTS[name]:
        errs.append("ADVCRYPTCHANGE %s" % ("missing" if ALERTS[name] else "raised"))
    # the legacy set has no bits past crypt_version_wpa3 (1 << 29); AKM bits mean a raw copy
    legacy = rec["dot11.advertisedssid.crypt_set"]
    if legacy >> 30 or (bits & BITS["wpa2"] and not legacy & LEGACY_WPA):
        errs.append("legacy crypt_set 0x%x" % legacy)
    if name in LEGACY and not legacy & LEGACY_BITS[LEGACY[name]]:
        errs.append("legacy crypt_set 0x%x lacks %s" % (legacy, LEGACY[name]))
    desc = "0x%016x \"%s\"" % (bits, rec.get("dot11.advertisedssid.crypt_string", ""))
    if errs:
        print("FAIL %s: %s: %s" % (name, desc, ", ".join(errs)))
        fail = 1
    else:
        print("ok   %s: %s" % (name, desc))

sys.exit(fail)
EOF
