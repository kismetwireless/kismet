# Checks the device list of one ocb_run.sh scenario, and for "logs" and "subtype6" the kismetdb
# log, the live WiGLE CSV and the kismetdb_to_wiglecsv output.
# Usage: ocb_check.py <scenario> <devices.json> [kismetdb live.wiglecsv converted.csv | alerts.json]
# Prints one summary line; exits 1 with the failed checks listed.
import csv, io, json, sqlite3, sys

OCB_BIT = 1 << 10
ITS_BIT = 1 << 11
BEACON_AP_BIT = 1 << 0
ADHOC_BIT = 1 << 1
PROBE_AP_BIT = 1 << 8
BASIC_AP, BASIC_CLIENT, BASIC_PEER = 1, 2, 8
NO_MAC = "00:00:00:00:00:00"

scenario, path = sys.argv[1], sys.argv[2]
logs = sys.argv[3:]
errors = []

def strict_json(raw):
    def bad_const(c): raise ValueError("non-JSON constant " + c)
    return json.loads(raw.decode("utf-8", "strict"), parse_constant=bad_const)

with open(path, "rb") as f:
    devs = strict_json(f.read())

bymac = {}
for d in devs:
    bymac.setdefault(d["kismet.device.base.macaddr"].upper(), []).append(d)

def dev(m):
    got = bymac.get(m.upper(), [])
    if len(got) != 1:
        errors.append("%s: %d devices" % (m, len(got)))
        return None
    return got[0]

def typeset(d): return d.get("dot11.device", {}).get("dot11.device.typeset", 0)
def basic(d): return d["kismet.device.base.basic_type_set"]
def max_signal(d): return d.get("kismet.device.base.signal", {}).get("kismet.common.signal.max_signal")
def freqs(m): return {str(int(float(k))) for k in m}
def seenby(d):
    s = d.get("kismet.device.base.seenby", {})
    return list(s.values()) if isinstance(s, dict) else s

def expect(m, what, got, want):
    if got != want:
        errors.append("%s %s: got %r, want %r" % (m, what, got, want))

def ocb_station(m, sig):
    d = dev(m)
    if d is None:
        return None
    expect(m, "type", d["kismet.device.base.type"], "Wi-Fi OCB")
    expect(m, "basic", basic(d), BASIC_PEER)
    expect(m, "ocb bit", bool(typeset(d) & OCB_BIT), True)
    if sig is not None:
        expect(m, "max signal", max_signal(d), sig)
        expect(m, "frequency", d["kismet.device.base.frequency"], 5900000)
        expect(m, "channel", d["kismet.device.base.channel"], "180")
    else:
        expect(m, "signal", max_signal(d), None)
    return d

def kept(m, type_, basic_want, sig):
    d = dev(m)
    if d is None:
        return None
    expect(m, "type", d["kismet.device.base.type"], type_)
    expect(m, "basic", basic(d), basic_want)
    expect(m, "ocb bit", bool(typeset(d) & OCB_BIT), False)
    expect(m, "max signal", max_signal(d), sig)
    expect(m, "5900 MHz seen", "5900000" in freqs(d.get("kismet.device.base.freq_khz_map", {})), False)
    expect(m, "channel", d["kismet.device.base.channel"], "36")
    expect(m, "frequency", d["kismet.device.base.frequency"], 5180000)
    return d

# An OCB station that took a BSS role: the role decides the type, and the channel and
# frequency agree
def became(m, type_, basic_want, sig, chan, khz):
    d = dev(m)
    if d is None:
        return None
    expect(m, "type", d["kismet.device.base.type"], type_)
    expect(m, "basic", basic(d), basic_want)
    expect(m, "ocb bit", bool(typeset(d) & OCB_BIT), True)
    expect(m, "max signal", max_signal(d), sig)
    expect(m, "channel", d["kismet.device.base.channel"], chan)
    expect(m, "frequency", d["kismet.device.base.frequency"], khz)
    return d

# Per-source records (tracker.devices.per_source_stats=true): the forged frames came from their
# own source, which must hold no record of the device at all, nor its signal or frequency
def no_forged_seenby(m, d):
    for s in seenby(d):
        sig = s.get("kismet.common.seenby.signal", {}).get("kismet.common.signal.max_signal")
        if sig == -30:
            errors.append("%s: per-source record with the forged signal" % m)
        if "5900000" in freqs(s.get("kismet.common.seenby.freq_khz_map", {})):
            errors.append("%s: per-source record with the forged frequency" % m)
    expect(m, "per-source records", len(seenby(d)), 1)

def read_csv(c):
    if c == "-":
        return []
    with open(c, "rb") as f:
        text = f.read().decode("utf-8", "strict")
    rows = list(csv.reader(io.StringIO(text, newline=""), strict=True))
    if len(rows) < 2 or not rows[0][0].startswith("WigleWifi-1.") or rows[1][0] != "MAC":
        errors.append("%s: no WiGLE pre-header and header" % c)
        return []
    out = []
    for r in rows[2:]:
        if len(r) != len(rows[1]):
            errors.append("%s: row of %d columns: %r" % (c, len(r), r))
            continue
        if r[-1] not in {"WIFI", "BT", "BLE", "GSM", "LTE", "WCDMA", "NR", "CDMA"}:
            errors.append("%s: type %r" % (c, r[-1]))
        out.append({"mac": r[0].upper(), "channel": int(r[4]), "freq": int(r[5]), "rssi": int(r[6]),
            "lat": float(r[7]), "lon": float(r[8]), "alt": float(r[9])})
    return out

# A2 of the 802.11 frame in a stored radiotap (DLT 127) packet
def stored_a2(dlt, blob):
    if dlt != 127 or blob is None or len(blob) < 4:
        return None
    hl = blob[2] | (blob[3] << 8)
    f = blob[hl:]
    return ":".join("%02X" % b for b in f[10:16]) if len(f) >= 16 else None

def packet_rows(db):
    con = sqlite3.connect("file:%s?mode=ro" % db, uri=True)
    try:
        return [(stored_a2(r[0], r[1]), r[2].upper(), r[3])
                for r in con.execute("SELECT dlt, packet, sourcemac, error FROM packets")]
    finally:
        con.close()

if "FF:FF:FF:FF:FF:FF" in bymac:
    errors.append("a device for the wildcard BSSID")

if scenario == "ocb":
    ocb_station("02:00:00:00:45:11", -55)
    ocb_station("02:00:00:00:45:12", -65)
    ocb_station("06:00:00:00:45:13", None)
    ocb_station("02:00:00:00:45:14", -70)
    expect("all", "device count", len(devs), 4)
elif scenario in ("forged", "forged_dupes", "forged_persource"):
    ap = kept("02:00:00:00:45:21", "Wi-Fi AP", BASIC_AP, -60)
    cl = kept("06:00:00:00:45:22", "Wi-Fi Client", BASIC_CLIENT, -50)
    sta = ocb_station("02:00:00:00:45:11", -55)
    if scenario == "forged_persource":
        for m, d in (("02:00:00:00:45:21", ap), ("06:00:00:00:45:22", cl)):
            if d is not None:
                no_forged_seenby(m, d)
        if sta is not None:
            s = seenby(sta)
            ok = [x for x in s if x.get("kismet.common.seenby.signal", {}).get("kismet.common.signal.max_signal") == -55
                    and "5900000" in freqs(x.get("kismet.common.seenby.freq_khz_map", {}))]
            expect("02:00:00:00:45:11", "per-source record with signal and frequency", len(ok), 1)
elif scenario == "order":
    # Both were OCB stations first, so they keep the bit; the BSS role decides what they are
    for m, t, b in (("02:00:00:00:45:31", "Wi-Fi AP", BASIC_AP), ("06:00:00:00:45:32", "Wi-Fi Client", BASIC_CLIENT)):
        d = dev(m)
        if d is None:
            continue
        expect(m, "type", d["kismet.device.base.type"], t)
        expect(m, "basic", basic(d), b)
        # The OCB frames after the BSS role add no signal (-30); those before it did (-40)
        expect(m, "max signal", max_signal(d), -40)
        expect(m, "channel", d["kismet.device.base.channel"], "36")
    d = dev("02:00:00:00:45:31")
    if d is not None:
        expect("02:00:00:00:45:31", "beacon bit", bool(typeset(d) & BEACON_AP_BIT), True)
elif scenario == "ocb_ap":
    # The senders of beacons and data take 5180 MHz; the beacons without a frequency gave none,
    # so that AP keeps the OCB channel and frequency.  Receiving a probe response is no BSS role
    # of its own, so its receiver stays an OCB station and its later OCB frames count.
    became("02:00:00:00:45:33", "Wi-Fi AP", BASIC_AP, -40, "36", 5180000)
    became("06:00:00:00:45:34", "Wi-Fi Client", BASIC_CLIENT, -40, "36", 5180000)
    ocb_station("06:00:00:00:45:35", -30)
    became("02:00:00:00:45:36", "Wi-Fi AP", BASIC_AP, -40, "180", 5900000)
    ocb_station("02:00:00:00:45:11", -55)
    expect("all", "device count", len(devs), 5)
elif scenario == "rx_only":
    # Forged frames to an ITS station, or naming it as BSSID, change nothing: it keeps its
    # role, its later CAMs decode and their signal counts
    m = "02:00:00:00:45:37"
    d = dev(m)
    if d is not None:
        expect(m, "basic", basic(d), BASIC_PEER)
        expect(m, "ocb, its bits", typeset(d) & (OCB_BIT | ITS_BIT), OCB_BIT | ITS_BIT)
        expect(m, "max signal", max_signal(d), -30)
        expect(m, "channel", d["kismet.device.base.channel"], "180")
        expect(m, "frequency", d["kismet.device.base.frequency"], 5900000)
        expect(m, "cam packets", d.get("its.device", {}).get("its.device.cam_packets"), 10)
    # Its own association moves MOVER to the BSS: a client on the AP's channel, no longer an ITS
    # station, and its later CAMs are refused
    m = "06:00:00:00:45:39"
    d = dev(m)
    if d is not None:
        expect(m, "type", d["kismet.device.base.type"], "Wi-Fi Client")
        expect(m, "basic", basic(d), BASIC_CLIENT)
        expect(m, "ocb, its bits", typeset(d) & (OCB_BIT | ITS_BIT), OCB_BIT)
        expect(m, "its.device", "its.device" in d, False)
        expect(m, "max signal", max_signal(d), -40)
        expect(m, "channel", d["kismet.device.base.channel"], "36")
        expect(m, "frequency", d["kismet.device.base.frequency"], 5180000)
elif scenario == "named_bss":
    # An ITS station named as BSSID (beacon, probe response, IBSS beacon, to-DS data) or as the
    # receiver (WDS, ad-hoc data) by a frame it didn't send keeps its role, type and channel,
    # records nothing of the frame, and its CAMs decode; the SSID alerts still see the beacons
    if len(logs) != 1:
        errors.append("want the alerts, got %d files" % len(logs))
    else:
        with open(logs[0], "rb") as f:
            headers = {a["kismet.alert.header"] for a in strict_json(f.read())}
        for h in ("APSPOOF", "FORMATSTRING", "SSIDCANARY"):
            expect("alerts", h, h in headers, True)
    for m in ("02:00:00:00:45:%x" % i for i in (0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x7a, 0x7b)):
        d = dev(m)
        if d is None:
            continue
        expect(m, "type", d["kismet.device.base.type"], "ITS Vehicle")
        expect(m, "basic", basic(d), BASIC_PEER)
        expect(m, "ocb, its bits", typeset(d) & (OCB_BIT | ITS_BIT), OCB_BIT | ITS_BIT)
        expect(m, "ap, probe, adhoc bits", typeset(d) & (BEACON_AP_BIT | PROBE_AP_BIT | ADHOC_BIT), 0)
        expect(m, "max signal", max_signal(d), -30)
        expect(m, "channel", d["kismet.device.base.channel"], "180")
        expect(m, "cam packets", d.get("its.device", {}).get("its.device.cam_packets"), 10)
        # Nothing of the forged frame is recorded on the station
        d11 = d.get("dot11.device", {})
        expect(m, "advertised ssids", len(d11.get("dot11.device.advertised_ssid_map") or {}), 0)
        expect(m, "responded ssids", len(d11.get("dot11.device.responded_ssid_map") or {}), 0)
        for f in ("kismet.device.base.name", "kismet.device.base.commonname"):
            expect(m, f + " not the forged ssid", d.get(f, "") in ("FoobarCanary%n", "its-test-ap"), False)
        expect(m, "associated clients", len(d11.get("dot11.device.associated_client_map") or {}), 0)
        expect(m, "client count", d11.get("dot11.device.num_associated_clients", 0), 0)
elif scenario == "ocb_wds":
    # An OCB station that transmitted WDS frames keeps the WDS AP role when it beacons and sends
    # null data
    m = "02:00:00:00:45:44"
    d = dev(m)
    if d is not None:
        expect(m, "type", d["kismet.device.base.type"], "Wi-Fi WDS AP")
        expect(m, "basic", basic(d), BASIC_AP | BASIC_PEER | BASIC_CLIENT)
        expect(m, "ocb bit", bool(typeset(d) & OCB_BIT), True)
    # Named as the source of a forged WDS frame is no WDS role: its own association still makes
    # it a client on the AP's channel
    m = "02:00:00:00:45:45"
    d = dev(m)
    if d is not None:
        expect(m, "type", d["kismet.device.base.type"], "Wi-Fi Client")
        expect(m, "basic", basic(d), BASIC_CLIENT)
        expect(m, "ocb bit", bool(typeset(d) & OCB_BIT), True)
        expect(m, "channel", d["kismet.device.base.channel"], "36")
elif scenario == "wds":
    d = dev("02:00:00:00:45:41")
    if d is not None:
        expect("02:00:00:00:45:41", "type", d["kismet.device.base.type"], "Wi-Fi WDS")
        expect("02:00:00:00:45:41", "basic", basic(d), BASIC_PEER)
        expect("02:00:00:00:45:41", "ocb bit", bool(typeset(d) & OCB_BIT), False)
        expect("02:00:00:00:45:41", "signal", max_signal(d), None)
    # The transmitter of the WDS frames is the WDS AP
    d = dev("02:00:00:00:45:43")
    if d is not None:
        expect("02:00:00:00:45:43", "type", d["kismet.device.base.type"], "Wi-Fi WDS AP")
        expect("02:00:00:00:45:43", "basic", basic(d), BASIC_AP | BASIC_PEER)
elif scenario == "logs":
    ocb_station("02:00:00:00:45:11", -55)
    ocb_station("02:00:00:00:45:14", -70)
    kept("02:00:00:00:45:21", "Wi-Fi AP", BASIC_AP, -60)
    if len(logs) != 3:
        errors.append("want the kismetdb, live and converted CSV, got %d files" % len(logs))
    else:
        rows = packet_rows(logs[0])
        ap_packets = [r for r in rows if r[0] == "02:00:00:00:45:21" and r[1] == "02:00:00:00:45:21"]
        # 20 beacons and 20 OCB frames claiming the AP; only the beacons make rows
        for c, want_rows in ((logs[1], None), (logs[2], 20)):
            out = read_csv(c)
            expect(c, "MACs", sorted({r["mac"] for r in out}), ["02:00:00:00:45:21"])
            forged = [r for r in out if r["rssi"] == -30 or r["freq"] == 5900]
            expect(c, "rows from forged OCB frames", len(forged), 0)
            for r in out:
                expect(c, "row position", (r["lat"], r["lon"], r["alt"]), (-30.0, -140.0, 0.0))
                expect(c, "row frequency/rssi", (r["freq"], r["rssi"]), (5180, -60))
            if want_rows is not None:
                expect(c, "rows", len(out), want_rows)
        expect("kismetdb", "AP packets logged", len(ap_packets), 40)
elif scenario == "subtype6":
    # Outside OCB, subtype 6 frames stay unclassified (flagged in error, no addresses), full or
    # header-only, and make no devices; an OCB Timing Advertisement cut in its fixed fields is
    # corrupt (no addresses, not flagged); a complete one makes an OCB station
    ocb_station("02:00:00:00:45:55", -60)
    for m in ("02:00:00:00:45:51", "02:00:00:00:45:52", "02:00:00:00:45:53", "02:00:00:00:45:54"):
        if m in bymac:
            errors.append("%s: a device" % m)
    if len(logs) != 3:
        errors.append("want the kismetdb, live and converted CSV, got %d files" % len(logs))
    else:
        rows = packet_rows(logs[0])
        for a2, want in (("02:00:00:00:45:52", (NO_MAC, 1)), ("02:00:00:00:45:54", (NO_MAC, 1)),
                ("02:00:00:00:45:53", (NO_MAC, 0)), ("02:00:00:00:45:55", ("02:00:00:00:45:55", 0))):
            got = [(r[1], r[2]) for r in rows if r[0] == a2]
            expect(a2, "logged packets (sourcemac, error)", got, [want])
        for c in logs[1:]:
            expect(c, "rows", len(read_csv(c)), 0)
elif scenario == "dupes_ta":
    # The quieter copies come first, the louder second source's are duplicates: one packet
    # per frame, and the duplicates' signal reaches the station
    d = ocb_station("02:00:00:00:45:61", -45)
    if d is not None:
        expect("02:00:00:00:45:61", "packets", d["kismet.device.base.packets.total"], 5)
        expect("02:00:00:00:45:61", "per-source records", len(seenby(d)), 2)
else:
    errors.append("unknown scenario " + scenario)

if errors:
    print("FAIL " + "; ".join(errors))
    sys.exit(1)

print("%d devices checked" % len(devs))
