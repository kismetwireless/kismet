# its_run.sh helper.  "probe" fetches what a scenario checks from the running server; "check"
# checks it, and for "logs" the kismetdb log, the KML and GPX exports and both WiGLE CSVs.
# Every reply and file is parsed strictly.
# Usage: its_check.py probe <port> <dir>
#        its_check.py check <scenario> <dir> [kismetdb live.wiglecsv converted.csv kml gpx]
# check prints one summary line; exits 1 with the failed checks listed.
import base64, csv, io, json, math, sqlite3, sys, urllib.error, urllib.request
import xml.etree.ElementTree as ET

OCB_BIT, ITS_BIT = 1 << 10, 1 << 11
BASIC_AP, BASIC_CLIENT, BASIC_PEER = 1, 2, 8

A, B, C = "02:00:00:00:4B:01", "02:00:00:00:4B:02", "02:00:00:00:4B:03"
R, O, R2 = "02:00:00:00:4B:04", "02:00:00:00:4B:05", "02:00:00:00:4B:06"
D = "02:00:00:00:4B:07"
E, F, G = "02:00:00:00:4B:08", "02:00:00:00:4B:09", "02:00:00:00:4B:0A"
H, J = "02:00:00:00:4B:0B", "02:00:00:00:4B:0C"
AP, CL = "02:00:00:00:4B:21", "06:00:00:00:4B:22"

SERVER_ALERTS = {"GLOBALHTTPDUSER", "LOGDISABLED"}
# kismet.gps in its_run.sh's logged scenarios
CAPTURE_POS = (-29.0, -139.0)

ITS_FIELDS = ["last_time", "station_id", "station_type", "station_type_name", "station_type_source", "gn_mid",
    "gn_manual",
    "gn_packets", "secured_packets", "undecoded_secured", "forwarded_packets", "parse_errors", "misplaced_cams",
    "cam_packets",
    "denm_packets", "mapem_packets", "spatem_packets", "ivim_packets", "cpm_packets", "vam_packets",
    "other_packets"]

# its.device.last_denm, on station C
DENM_FIELDS = ["last_time", "action_station_id", "action_sequence", "detection_time", "reference_time",
    "termination", "event_position_valid", "event_lat", "event_lon", "station_type", "cause_valid", "cause",
    "subcause", "validity_duration"]

# its_pcaps.py: station ids, C's DENMs (the newest is sequence 4) and their event position
IDS = {A: 0xa0000001, B: 0xb0000002, C: 0xc0000003, R: 0xd0000004, F: 0x80000009, G: 0x8000000a, AP: 0xf0000021}
DETECTION = 0x0123456789
EVENT = (-32.5, -142.5)

# The device type an ITS station shows for its station type (phy_80211_its.h device_kind_of)
def its_type(st):
    if st in (1, 2, 12, 13):
        return "ITS VRU"
    if 3 <= st <= 11 or st == 14:
        return "ITS Vehicle"
    if st == 15:
        return "ITS Roadside Unit"
    return "ITS Station"

def strict_json(raw):
    def bad_const(c): raise ValueError("non-JSON constant " + c)
    return json.loads(raw.decode("utf-8", "strict"), parse_constant=bad_const)

def probe(port, d):
    auth = "Basic " + base64.b64encode(b"itstest:itstest").decode()

    def req(path, body=None):
        r = urllib.request.Request("http://127.0.0.1:%s%s" % (port, path),
                data=None if body is None else json.dumps(body).encode(),
                headers={"Authorization": auth, "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(r, timeout=30) as f:
                return f.status, f.read()
        except urllib.error.HTTPError as e:
            return e.code, e.read()

    out = {}
    for name, path, body in [
            ("devices", "/devices/views/all/last-time/0/devices.json", None),
            ("view", "/devices/views/phydot11_its/devices.json", None),
            ("alerts", "/alerts/all_alerts.json", None),
            ("status", "/phy/phy80211/its/status.json", None),
            ("fields", "/devices/views/all/devices.json",
                {"fields": ["kismet.device.base.macaddr"] + ["its.device/its.device." + f for f in ITS_FIELDS] +
                    ["its.device/its.device.last_denm/its.denm." + f for f in DENM_FIELDS]})]:
        code, raw = req(path, body)
        out[name] = {"code": code, "body": strict_json(raw) if code == 200 else None}

    # Device rules over every its.device field on station A, and every last_denm field on C,
    # when they're there
    keys = {}
    for dv in out["devices"]["body"] or []:
        if dv["kismet.device.base.macaddr"].upper() in (A, C):
            keys[dv["kismet.device.base.macaddr"].upper()] = dv["kismet.device.base.key"]
    if A in keys:
        rules = "\n".join("rule f_%s { when exists(its.device/its.device.%s) }" % (f, f) for f in ITS_FIELDS)
        rules += "\nrule f_type { when its.device/its.device.station_type == 5 }"
        code, raw = req("/devices/rules/test.cmd", {"rules": rules, "device": keys[A]})
        out["rules"] = {"code": code, "body": strict_json(raw) if code == 200 else None}
    if C in keys:
        rules = "\n".join("rule d_%s { when exists(its.device/its.device.last_denm/its.denm.%s) }" % (f, f)
                for f in DENM_FIELDS)
        rules += "\nrule d_cause_value { when its.device/its.device.last_denm/its.denm.cause == 2 }"
        code, raw = req("/devices/rules/test.cmd", {"rules": rules, "device": keys[C]})
        out["denm_rules"] = {"code": code, "body": strict_json(raw) if code == 200 else None}

    with open(d + "/probe.json", "w") as f:
        json.dump(out, f)

def check(scenario, d, logs):
    errors = []
    with open(d + "/probe.json", "rb") as f:
        p = strict_json(f.read())

    def expect(m, what, got, want):
        if got != want:
            errors.append("%s %s: got %r, want %r" % (m, what, got, want))

    def near(m, what, got, want, tol=1e-4):
        if not isinstance(got, (int, float)) or abs(got - want) > tol:
            errors.append("%s %s: got %r, want %r" % (m, what, got, want))

    bymac = {}
    for dv in p["devices"]["body"]:
        bymac.setdefault(dv["kismet.device.base.macaddr"].upper(), []).append(dv)

    def dev(m):
        got = bymac.get(m, [])
        if len(got) != 1:
            errors.append("%s: %d devices" % (m, len(got)))
            return None
        return got[0]

    def typeset(dv): return dv.get("dot11.device", {}).get("dot11.device.typeset", 0)
    def last_rep(dv): return dv.get("kismet.device.base.reported_location", {}).get("kismet.common.location.last")

    def its_station(m, packets, st, lat, lon, speed, heading, alt=None, station_id=None, denm=False, **counts):
        dv = dev(m)
        if dv is None:
            return None
        expect(m, "type", dv["kismet.device.base.type"], its_type(st))
        expect(m, "basic", dv["kismet.device.base.basic_type_set"], BASIC_PEER)
        expect(m, "its bit", bool(typeset(dv) & ITS_BIT), True)
        expect(m, "ocb bit", bool(typeset(dv) & OCB_BIT), True)
        s = dv.get("its.device")
        if s is None:
            errors.append("%s: no its.device" % m)
            return dv
        expect(m, "gn_packets", s["its.device.gn_packets"], packets)
        expect(m, "station_type", s["its.device.station_type"], st)
        expect(m, "gn_mid", s["its.device.gn_mid"].upper(), m)
        # Only from the station's own CAMs; absent without one
        expect(m, "station_id", s.get("its.device.station_id"), station_id)
        if not denm:
            expect(m, "last_denm", s.get("its.device.last_denm"), None)
        for k, v in counts.items():
            expect(m, k, s.get("its.device." + k), v)
        loc = last_rep(dv)
        if loc is None:
            errors.append("%s: no reported location" % m)
            return dv
        near(m, "lon", loc["kismet.common.location.geopoint"][0], lon)
        near(m, "lat", loc["kismet.common.location.geopoint"][1], lat)
        near(m, "speed", loc.get("kismet.common.location.speed", 0), speed, 1e-3)
        # An unknown heading is 0 and not marked valid; a known one, north included, is
        near(m, "heading", loc.get("kismet.common.location.heading"), heading or 0.0, 1e-3)
        expect(m, "heading_valid", loc.get("kismet.common.location.heading_valid"),
                None if heading is None else 1)
        # A CAM's altitude makes a 3D position; without one it stays 2D
        expect(m, "fix", loc.get("kismet.common.location.fix"), 2 if alt is None else 3)
        near(m, "alt", loc.get("kismet.common.location.alt", 0), alt or 0.0, 1e-3)
        return dv

    def last_denm(m, seq, cause, subcause):
        dv = dev(m)
        d = (dv or {}).get("its.device", {}).get("its.device.last_denm")
        if d is None:
            errors.append("%s: no last_denm" % m)
            return
        want = {"action_station_id": IDS[m], "action_sequence": seq, "detection_time": DETECTION + seq,
                "reference_time": DETECTION + seq + 1, "termination": 0, "event_position_valid": 1,
                "station_type": 15 if m == C else 5, "cause_valid": 1, "cause": cause, "subcause": subcause}
        for k, v in want.items():
            expect(m, "denm " + k, d.get("its.denm." + k), v)
        near(m, "denm event lat", d.get("its.denm.event_lat"), EVENT[0])
        near(m, "denm event lon", d.get("its.denm.event_lon"), EVENT[1])
        if not isinstance(d.get("its.denm.last_time"), int) or d["its.denm.last_time"] < 1_700_000_000:
            errors.append("%s: denm last_time %r" % (m, d.get("its.denm.last_time")))

    def ocb_only(m):
        dv = dev(m)
        if dv is None:
            return None
        expect(m, "type", dv["kismet.device.base.type"], "Wi-Fi OCB")
        expect(m, "its bit", bool(typeset(dv) & ITS_BIT), False)
        expect(m, "its.device", "its.device" in dv, False)
        expect(m, "reported location", last_rep(dv), None)
        return dv

    view = p["view"]
    status = p["status"]
    alerts = p["alerts"]["body"] or []
    spoof = [a for a in alerts if a.get("kismet.alert.header") == "DOT11OCBSPOOF"]
    unsigned = [a for a in alerts if a.get("kismet.alert.header") == "DOT11ITSUNSIGNED"]
    # Beyond the test server's own setup alerts, only the spoof alert may be raised, and the
    # unsigned one where it's turned on
    allowed = SERVER_ALERTS | {"DOT11OCBSPOOF"}
    if scenario in ("unsigned", "unsignedrate"):
        allowed = SERVER_ALERTS | {"DOT11ITSUNSIGNED"}
    other = sorted({a.get("kismet.alert.header") for a in alerts} - allowed)
    expect("alerts", "others", other, [])

    if scenario in ("its", "logs", "noview"):
        # A: 10 unsecured CAMs, then WSMP, an encrypted packet, an older CAM claiming another
        # type, place and station id, two older ones that don't decode (a DENM header on the
        # CAM port, a CAM cut short) and an older one shifted off its place; the older ones count
        # but don't move or retype it
        its_station(A, 14, 5, -30.0, -140.0, 50.004, 90.0, alt=123.45, station_id=IDS[A], cam_packets=14,
                undecoded_secured=1, secured_packets=0, forwarded_packets=0, parse_errors=2, misplaced_cams=1,
                station_type_name="passenger car", station_type_source="cam")
        # B: signed CAMs, heading out of range (unknown), reversing, altitude unavailable
        its_station(B, 10, 5, -31.0, -141.0, 18.0, None, station_id=IDS[B], cam_packets=10,
                secured_packets=10, parse_errors=0, station_type_source="cam")
        # C: DENMs from a roadside unit, raw 802.11 with an FCS, heading north; no CAM, so no
        # station id and its type from its DENMs; the newest DENM shown, the older one with
        # another cause only counted, and its event position isn't C's
        its_station(C, 6, 15, -32.0, -142.0, 0.0, 0.0, denm=True, denm_packets=6, cam_packets=0,
                parse_errors=0, station_type_name="roadside unit", station_type_source="denm")
        last_denm(C, 4, 2, 3)
        # R: its own CAMs at its own position (the last one out of range moves nothing); O's
        # packets, DENMs, only counted
        its_station(R, 21, 6, -33.0, -143.0, 72.0, 180.0, alt=500.0, station_id=IDS[R], cam_packets=11,
                denm_packets=0, forwarded_packets=10, parse_errors=0, station_type_source="cam")
        # D: a roadside unit by its first packet's GN address; retyped (an ITS Vehicle) by its
        # own DENMs, and neither its unknown GN type nor the newer DENM it repeats for O changes that
        its_station(D, 5, 10, -34.0, -144.0, 0.0, 0.0, denm=True, denm_packets=4, other_packets=1, cam_packets=0,
                parse_errors=0, station_type_name="special vehicle", station_type_source="denm")
        # E: every CAM shifted, so its type is its GN address's, with no station id or altitude
        its_station(E, 5, 5, -36.0, -145.0, 36.0, 270.0, cam_packets=5, misplaced_cams=5, parse_errors=0,
                station_type_name="passenger car", station_type_source="gn")
        # F: the CAM 900 m away gives the station id; the newer one 1100 m away doesn't, drops the
        # first one's type for the GN address's, and leaves the header's position without altitude
        its_station(F, 2, 5, -37.0, -146.0, 36.0, 270.0, station_id=IDS[F], cam_packets=2, misplaced_cams=1,
                parse_errors=0, station_type_name="passenger car", station_type_source="gn")
        # G: typed by a CAM it had no position to check by, then by its GN address
        its_station(G, 4, 5, -36.0, -147.0, 36.0, 270.0, station_id=IDS[G], cam_packets=4, misplaced_cams=3,
                parse_errors=0, station_type_name="passenger car", station_type_source="gn")
        ocb_only(R2)
        expect(O, "devices", len(bymac.get(O, [])), 0)
        expect("alerts", "OCB spoof", len(spoof), 0)
        expect("status", "ignored_infra", (status["body"] or {}).get("dot11.its.ignored_infra"), 0)
        expect("status", "decode", (status["body"] or {}).get("dot11.its.decode"), 1)
        if scenario == "noview":
            expect("view", "code", view["code"], 404)
        else:
            vm = sorted(x["kismet.device.base.macaddr"].upper() for x in view["body"] or [])
            expect("view", "members", vm, sorted([A, B, C, R, D, E, F, G]))

        # Field paths through its.device and device rules over each field
        fa = [x for x in p["fields"]["body"] or [] if x.get("kismet.device.base.macaddr", "").upper() == A]
        if len(fa) != 1:
            errors.append("fields: %d rows for A" % len(fa))
        else:
            for f in ITS_FIELDS:
                if "its.device." + f not in fa[0]:
                    errors.append("fields: no its.device.%s" % f)
        rules = p.get("rules", {}).get("body") or {}
        expect("rules", "ok", rules.get("ok"), True)
        for f in ITS_FIELDS + ["type"]:
            expect("rules", f, rules.get("matches", {}).get("f_" + f), True)

        # Field paths and rules through its.device.last_denm, on C
        fc = [x for x in p["fields"]["body"] or [] if x.get("kismet.device.base.macaddr", "").upper() == C]
        if len(fc) != 1:
            errors.append("fields: %d rows for C" % len(fc))
        else:
            for f in DENM_FIELDS:
                if "its.denm." + f not in fc[0]:
                    errors.append("fields: no its.denm.%s" % f)
        rules = p.get("denm_rules", {}).get("body") or {}
        expect("denm rules", "ok", rules.get("ok"), True)
        for f in DENM_FIELDS + ["cause_value"]:
            expect("denm rules", f, rules.get("matches", {}).get("d_" + f), True)

    elif scenario in ("hidedata", "nodecode"):
        for m in (A, B, C, R, R2, D, E, F, G):
            ocb_only(m)
        expect(O, "devices", len(bymac.get(O, [])), 0)
        expect("view", "code", view["code"], 404)
        expect("status", "decode", (status["body"] or {}).get("dot11.its.decode"), 0)

    elif scenario == "forged":
        for m, type_, basic in ((AP, "Wi-Fi AP", BASIC_AP), (CL, "Wi-Fi Client", BASIC_CLIENT)):
            dv = dev(m)
            if dv is None:
                continue
            expect(m, "type", dv["kismet.device.base.type"], type_)
            expect(m, "basic", dv["kismet.device.base.basic_type_set"], basic)
            expect(m, "its bit", bool(typeset(dv) & (ITS_BIT | OCB_BIT)), False)
            expect(m, "its.device", "its.device" in dv, False)
            expect(m, "reported location", last_rep(dv), None)
        its_station(A, 5, 5, -30.0, -140.0, 50.004, 90.0, alt=123.45, station_id=IDS[A], cam_packets=5)
        expect("status", "ignored_infra", (status["body"] or {}).get("dot11.its.ignored_infra"), 10)
        claimed = sorted({a["kismet.alert.source_mac"].upper() for a in spoof})
        if not spoof or any(m not in (AP, CL) for m in claimed):
            errors.append("alerts: OCB spoof alerts for %r" % claimed)
        for a in spoof:
            if "access point" not in a["kismet.alert.text"] and "client" not in a["kismet.alert.text"]:
                errors.append("alert text names no role: %r" % a["kismet.alert.text"])

    elif scenario == "forgefirst":
        # The CAMs came first and made ITS stations; the AP's beacons and the client's data
        # drop them again (the OCB bit stays, as for any OCB frame seen)
        for m, type_, basic, role in ((AP, "Wi-Fi AP", BASIC_AP, "access point"),
                (CL, "Wi-Fi Client", BASIC_CLIENT, "client")):
            dv = dev(m)
            if dv is None:
                continue
            expect(m, "type", dv["kismet.device.base.type"], type_)
            expect(m, "basic", dv["kismet.device.base.basic_type_set"], basic)
            expect(m, "its bit", bool(typeset(dv) & ITS_BIT), False)
            expect(m, "its.device", "its.device" in dv, False)
            expect(m, "reported location", last_rep(dv), None)
            expect(m, "reported location key", "kismet.device.base.reported_location" in dv, False)
            texts = [a["kismet.alert.text"] for a in spoof if a["kismet.alert.source_mac"].upper() == m]
            if len(texts) != 1 or "now seen as " + role not in texts[0]:
                errors.append("%s: spoof alerts %r" % (m, texts))
        # The AP's station id and DENM went with its its.device; A keeps its own.  A's DENM came
        # after its CAMs, so its last position has no altitude.
        its_station(A, 6, 5, -30.0, -140.0, 50.004, 90.0, station_id=IDS[A], denm=True, cam_packets=5,
                denm_packets=1)
        last_denm_a = (dev(A) or {}).get("its.device", {}).get("its.device.last_denm") or {}
        expect(A, "denm station", last_denm_a.get("its.denm.action_station_id"), IDS[A])
        expect("status", "ignored_infra", (status["body"] or {}).get("dot11.its.ignored_infra"), 0)
        expect("status", "revoked", (status["body"] or {}).get("dot11.its.revoked"), 2)
        vm = sorted(x["kismet.device.base.macaddr"].upper() for x in view["body"] or [])
        expect("view", "members", vm, [A])

    elif scenario in ("unsigned", "unsignedrate"):
        # One alert for each station with unsigned messages of its own, though each sent many
        n = 55 if scenario == "unsignedrate" else 10
        got = sorted((a["kismet.alert.source_mac"].upper(), a["kismet.alert.text"].split(" sent a ")[-1][:4])
                for a in unsigned)
        expect("alerts", "unsigned", got, [(A, "CAM "), (C, "CAM "), (D, "DENM"), (F, "DENM"), (H, "CAM ")])
        for m, field, want in ((A, "cam_packets", n), (C, "cam_packets", n), (D, "denm_packets", n),
                (F, "denm_packets", n), (F, "parse_errors", n), (G, "denm_packets", 10),
                (B, "cam_packets", 5), (B, "undecoded_secured", 5), (B, "forwarded_packets", 5),
                (R, "ivim_packets", 5), (H, "misplaced_cams", n), (J, "misplaced_cams", 5)):
            expect(m, field, ((dev(m) or {}).get("its.device") or {}).get("its.device." + field), want)
        for m in (R2, E):
            ocb_only(m)

    if scenario == "logs":
        check_logs(logs, errors, {
                A: {(-30.0, -140.0, 90.0)},
                B: {(-31.0, -141.0, 0.0)},
                C: {(-32.0, -142.0, 0.0)},
                R: {(-33.0, -143.0, 180.0)},
                D: {(-34.0, -144.0, 0.0)},
                E: {(-36.0, -145.0, 270.0)},
                F: {(-37.0, -146.0, 270.0)},
                G: {(-36.0, -147.0, 270.0)}},
            {A: (-30.0, -140.0), B: (-31.0, -141.0), C: (-32.0, -142.0), R: (-33.0, -143.0),
                D: (-34.0, -144.0), E: (-36.0, -145.0), F: (-37.0, -146.0),
                G: (-36.0, -147.0)})
    elif scenario == "forged":
        # The forged positions reach no row or export: the AP and client stay where the
        # capture GPS saw them (the exports name an AP by its SSID)
        check_logs(logs, errors, {A: {(-30.0, -140.0, 90.0)}},
            {A: (-30.0, -140.0), "ITS-TEST-AP": CAPTURE_POS, CL: CAPTURE_POS})
    elif scenario == "forgefirst":
        # Packet rows logged before the AP and client were seen keep the positions the CAMs
        # claimed (a known limit); the device records, and so KML and GPX, don't
        check_logs(logs, errors, {A: {(-30.0, -140.0, 90.0)}, AP: {(-40.0, -160.0, 0.0)},
                CL: {(-41.0, -161.0, 0.0)}},
            {A: (-30.0, -140.0), "ITS-TEST-AP": CAPTURE_POS, CL: CAPTURE_POS})

    if errors:
        print("; ".join(errors))
        return 1
    print("%d devices, %d in the ITS view, %d spoof alerts" % (len(p["devices"]["body"]),
        len(view["body"] or []), len(spoof)))
    return 0

def check_logs(logs, errors, expect_rows, want):
    db, live, conv, kml, gpx = logs

    # Packet rows carry the station's reported position only for its own packets; an unknown
    # heading is 0, as before (a NULL would show up as None and fail)
    con = sqlite3.connect("file:%s?mode=ro" % db, uri=True)
    rows = con.execute("SELECT sourcemac, reported_lat, reported_lon, reported_speed, reported_heading "
            "FROM packets").fetchall()
    con.close()
    seen = {}
    for mac, lat, lon, spd, hdg in rows:
        mac = mac.upper()
        if lat == 0 and lon == 0:
            continue
        seen.setdefault(mac, set()).add((round(lat, 4), round(lon, 4), None if hdg is None else round(hdg, 1)))
    for m, rows_want in expect_rows.items():
        if seen.get(m) != rows_want:
            errors.append("kismetdb %s reported rows: %r, want %r" % (m, seen.get(m), rows_want))
    for m in seen:
        if m not in expect_rows:
            errors.append("kismetdb %s has reported rows" % m)

    # WiGLE: no OCB or ITS station anywhere
    for name, path in (("live", live), ("converted", conv)):
        if path == "-":
            continue
        with open(path, "rb") as f:
            text = f.read().decode("utf-8", "strict")
        lines = text.splitlines()
        if len(lines) < 2 or not lines[0].startswith("WigleWifi-1.6"):
            errors.append("%s CSV: no WiGLE header" % name)
            continue
        for row in csv.reader(io.StringIO("\n".join(lines[2:]))):
            if row and row[0].upper() in (A, B, C, R, R2, D, E, F, G):
                errors.append("%s CSV: row for %s" % (name, row[0]))

    # KML and GPX place each ITS station at the position it reported, others where they were seen
    for name, path in (("kml", kml), ("gpx", gpx)):
        with open(path, "rb") as f:
            raw = f.read()
        raw.decode("utf-8", "strict")
        # Our own tools' output, but parsed without a DTD all the same
        if b"<!DOCTYPE" in raw or b"<!ENTITY" in raw:
            errors.append("%s: has a DTD" % name)
            continue
        root = ET.fromstring(raw)
        found = {}
        for el in root.iter():
            tag = el.tag.split("}")[-1]
            text = " ".join(t for t in el.itertext()).upper()
            if name == "kml" and tag == "Placemark":
                coords = [c for c in el.iter() if c.tag.split("}")[-1] == "coordinates"]
                for m in want:
                    if m in text and coords:
                        lon, lat = (float(v) for v in coords[0].text.strip().split(",")[:2])
                        found[m] = (lat, lon)
            if name == "gpx" and tag == "wpt":
                for m in want:
                    if m in text:
                        found[m] = (float(el.get("lat")), float(el.get("lon")))
        for m, (lat, lon) in want.items():
            got = found.get(m)
            if got is None or abs(got[0] - lat) > 1e-3 or abs(got[1] - lon) > 1e-3:
                errors.append("%s %s: %r, want %r" % (name, m, got, (lat, lon)))

if __name__ == "__main__":
    if sys.argv[1] == "probe":
        probe(sys.argv[2], sys.argv[3])
        sys.exit(0)
    sys.exit(check(sys.argv[2], sys.argv[3], sys.argv[4:]))
