# adsb_heading_run.sh helper: "build" writes a kismetdb log of ADS-B frames for the kismetdb
# replay source; "check" checks the server's devices for the heading each aircraft reported.
# Aircraft H sends positions and a ground velocity heading north-east, Z a velocity due north
# (heading 0, still known), N positions only (no heading).  Made-up ICAO addresses, open-ocean
# positions.
# Usage: adsb_heading.py build <out.kismet>
#        adsb_heading.py check <devices.json>
import json, math, sqlite3, sys

H, Z, N = 0xF0A001, 0xF0A002, 0xF0A003
POS = {H: (-30.5, -150.25), Z: (-31.5, -151.25), N: (-32.5, -152.25)}
ALT_FT = 10000

def crc24(data):
    crc = 0
    for b in data:
        crc ^= b << 16
        for _ in range(8):
            crc <<= 1
            if crc & 0x1000000:
                crc ^= 0x1FFF409
    return crc & 0xFFFFFF

def df17(icao, me):
    msg = bytes([0x8D]) + icao.to_bytes(3, "big") + me.to_bytes(7, "big")
    return (msg + crc24(msg).to_bytes(3, "big")).hex().upper()

def cpr_nl(lat):
    if abs(lat) >= 87:
        return 1 if abs(lat) > 87 else 2
    a = 1 - math.cos(math.pi / 30)
    return int(math.floor(2 * math.pi / math.acos(1 - a / math.cos(math.pi / 180 * abs(lat)) ** 2)))

def cpr_encode(lat, lon, odd):
    dlat = 360 / (60 - odd)
    yz = math.floor(131072 * ((lat % dlat) / dlat) + 0.5)
    rlat = dlat * (yz / 131072 + math.floor(lat / dlat))
    dlon = 360 / max(cpr_nl(rlat) - odd, 1)
    xz = math.floor(131072 * ((lon % dlon) / dlon) + 0.5)
    return yz & 0x1FFFF, xz & 0x1FFFF

def position(icao, odd):
    lat, lon = POS[icao]
    yz, xz = cpr_encode(lat, lon, odd)
    n = (ALT_FT + 1000) // 25
    alt = ((n >> 4) << 5) | 0x10 | (n & 0xF)
    me = (11 << 51) | (alt << 36) | (odd << 34) | (yz << 17) | xz
    return df17(icao, me)

def velocity(icao, ew_kt, ns_kt):
    dew, vew = (1 if ew_kt < 0 else 0), abs(ew_kt) + 1
    dns, vns = (1 if ns_kt < 0 else 0), abs(ns_kt) + 1
    me = (19 << 51) | (1 << 48) | (dew << 42) | (vew << 32) | (dns << 31) | (vns << 21)
    return df17(icao, me)

def build(path):
    rows = []
    for icao in (H, Z, N):
        rows += [position(icao, 0), position(icao, 1)]
    rows += [velocity(H, 100, 100), velocity(Z, 0, 200)]
    # Positions again: the heading the aircraft reported stays with it
    for icao in (H, Z, N):
        rows += [position(icao, 0), position(icao, 1)]

    db = sqlite3.connect(path)
    db.execute("CREATE TABLE KISMET (kismet_version TEXT, db_version INT, db_module TEXT)")
    db.execute("INSERT INTO KISMET VALUES ('test', 9, 'kismetlog')")
    db.execute("CREATE TABLE packets (ts_sec INT, ts_usec INT, phyname TEXT, sourcemac TEXT, "
            "destmac TEXT, transmac TEXT, frequency REAL, devkey TEXT, lat REAL, lon REAL, "
            "alt REAL, speed REAL, heading REAL, packet_len INT, packet_full_len INT, signal INT, "
            "datasource TEXT, dlt INT, packet BLOB, error INT, tags TEXT, datarate REAL, hash INT, "
            "packetid INT)")
    db.execute("CREATE TABLE data (ts_sec INT, ts_usec INT, phyname TEXT, devmac TEXT, lat REAL, "
            "lon REAL, alt REAL, speed REAL, heading REAL, datasource TEXT, type TEXT, json TEXT)")
    for i, hexmsg in enumerate(rows):
        db.execute("INSERT INTO data VALUES (?, ?, 'ADSB', '00:00:00:00:00:00', 0, 0, 0, 0, 0, "
                "'00000000-0000-0000-0000-000000000000', 'adsb', ?)",
                (1_790_000_000 + i // 10, (i % 10) * 100_000, json.dumps({"adsb_raw_msg": hexmsg})))
    db.commit()
    db.close()

def strict_json(raw):
    def bad_const(c): raise ValueError("non-JSON constant " + c)
    return json.loads(raw.decode("utf-8", "strict"), parse_constant=bad_const)

def check(path):
    with open(path, "rb") as f:
        devs = strict_json(f.read())
    errors = []
    byicao = {}
    for d in devs:
        a = d.get("adsb.device")
        if a:
            byicao[int(a["adsb.device.icao"], 16) if isinstance(a["adsb.device.icao"], str)
                    else a["adsb.device.icao"]] = d

    # (heading, valid): H north-east from its velocity, Z due north, N none (0, not marked)
    want = {H: (45.0, True), Z: (0.0, True), N: (0.0, False)}
    for icao, (heading, valid) in want.items():
        d = byicao.get(icao)
        if d is None:
            errors.append("%06X: no device" % icao)
            continue
        last = d.get("kismet.device.base.reported_location", {}).get("kismet.common.location.last")
        if last is None:
            errors.append("%06X: no reported location" % icao)
            continue
        lon, lat = last["kismet.common.location.geopoint"]
        if abs(lat - POS[icao][0]) > 1e-3 or abs(lon - POS[icao][1]) > 1e-3:
            errors.append("%06X: position %r, want %r" % (icao, (lat, lon), POS[icao]))
        if "kismet.common.location.heading" not in last:
            errors.append("%06X: no heading key" % icao)
        elif abs(last["kismet.common.location.heading"] - heading) > 1e-3:
            errors.append("%06X: heading %r, want %r" % (icao, last["kismet.common.location.heading"], heading))
        got_valid = last.get("kismet.common.location.heading_valid") == 1
        if got_valid != valid:
            errors.append("%06X: heading_valid %r, want %r" % (icao,
                last.get("kismet.common.location.heading_valid"), valid))
    if errors:
        print("; ".join(errors))
        return 1
    print("%d aircraft checked" % len(want))
    return 0

if __name__ == "__main__":
    if sys.argv[1] == "build":
        build(sys.argv[2])
        sys.exit(0)
    sys.exit(check(sys.argv[2]))
