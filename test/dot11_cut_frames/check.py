# Checks one cut frame scenario's alerts and devices against the expect.json cut_pcaps.py wrote.
# Prints "<checks> -" when everything matches, or "<checks> <problem,...>".
# Usage: check.py <scenario work dir>
import json, sys

FIELDS = ("crypt_bitfield", "crypt_string", "wpa_mfp_supported", "wpa_mfp_required", "wps_state",
          "dot11d_country", "maxrate")
MAPS = {"adv": "dot11.device.advertised_ssid_map", "resp": "dot11.device.responded_ssid_map"}

def load(p):
    with open(p, "rb") as f:
        return json.loads(f.read().decode("utf-8", "strict"),
                parse_constant=lambda c: (_ for _ in ()).throw(ValueError(c)))

d = sys.argv[1]
expect = load(d + "/expect.json")
alerts = load(d + "/alerts.json")
devices = {dev["kismet.device.base.macaddr"]: dev for dev in load(d + "/devices.json")}

def ssids(mac, smap):
    dev = devices.get(mac)
    if dev is None:
        return None
    recs = (dev.get("dot11.device") or {}).get(MAPS[smap]) or []
    # The map serializes as a list of records, or as an object keyed by the SSID hash
    return list(recs.values()) if isinstance(recs, dict) else recs

def record(mac, smap):
    recs = ssids(mac, smap) or []
    named = [r for r in recs if r.get("dot11.advertisedssid.ssid_len", 0) != 0]
    return named[0] if named else (recs[0] if recs else None)

bad, checks = [], 0
for mac, e in sorted(expect.items()):
    mine = [a for a in alerts if a.get("kismet.alert.source_mac") == mac.upper()]
    for h, n in e["alerts"].items():
        got = len([a for a in mine if a["kismet.alert.header"] == h])
        checks += 1
        if got != n:
            bad.append("%s:%s=%d" % (mac[-5:], h, got))

    if "removed" in e:
        for a in mine:
            if a["kismet.alert.header"] == "ADVCRYPTCHANGE":
                checks += 1
                if "removed " + e["removed"] not in a["kismet.alert.text"]:
                    bad.append("%s:text" % mac[-5:])

    smap = e.get("map", "adv")
    recs = ssids(mac.upper(), smap)
    checks += 1
    if recs is None:
        bad.append("%s:nodevice" % mac[-5:])
        continue
    if len(recs) != e["ssids"]:
        bad.append("%s:ssids=%d" % (mac[-5:], len(recs)))

    if "ref" in e:
        ref = e["ref"].upper()
        mr, rr = record(mac.upper(), smap), record(ref, smap)
        checks += 1
        if mr is None or rr is None:
            bad.append("%s:norecord" % mac[-5:])
            continue
        for f in FIELDS:
            k = "dot11.advertisedssid." + f
            checks += 1
            if mr.get(k) != rr.get(k):
                bad.append("%s:%s=%s/%s" % (mac[-5:], f, mr.get(k), rr.get(k)))
        checks += 1
        mc, rc = devices[mac.upper()].get("kismet.device.base.crypt"), devices[ref].get("kismet.device.base.crypt")
        if mc != rc:
            bad.append("%s:devcrypt=%s/%s" % (mac[-5:], mc, rc))

print("%d %s" % (checks, ",".join(bad).replace(" ", "_") or "-"))
