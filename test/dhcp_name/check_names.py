# Check device names from DHCP against name_pcaps.py's manifest, after a server replayed both
# captures.  Usage:
#   check_names.py <manifest.json> <on|off> devices <devices.json>
#   check_names.py <manifest.json> <on|off> kismetdb <file.kismet>
# devices.json is the raw body of /devices/views/all/devices.json; kismetdb reads the device
# records logged in the devices table.  Both are parsed strictly (UTF-8, no NaN).  Each MAC
# must carry the expected name, kismet.device.base.name_source "dhcp" and a name_time exactly
# when the name came from DHCP, and a common name of the name or the MAC.  Exit 1 on any miss.
import json, sqlite3, sys

PHYS = {"wired": "IEEE802.3", "wifi": "IEEE802.11"}

def strict(raw):
    def bad(c):
        raise ValueError("non-finite number " + c)
    return json.loads(raw.decode("utf-8", "strict"), parse_constant=bad)

def from_api(path):
    with open(path, "rb") as f:
        return strict(f.read())

def from_kismetdb(path):
    db = sqlite3.connect("file:%s?mode=ro" % path, uri=True)
    out = []
    for (blob,) in db.execute("SELECT device FROM devices"):
        out.append(strict(blob if isinstance(blob, bytes) else blob.encode("utf-8")))
    return out

def main():
    if len(sys.argv) != 5 or sys.argv[2] not in ("on", "off") or sys.argv[3] not in ("devices", "kismetdb"):
        sys.exit("usage: check_names.py <manifest.json> <on|off> devices|kismetdb <file>")
    expect = json.load(open(sys.argv[1]))["expect"]
    mode = sys.argv[2]
    devs = from_api(sys.argv[4]) if sys.argv[3] == "devices" else from_kismetdb(sys.argv[4])

    by = {}
    errs = []
    for d in devs:
        key = (d.get("kismet.device.base.phyname"), d.get("kismet.device.base.macaddr", "").upper())
        by[key] = d
        has_src = "kismet.device.base.name_source" in d
        has_time = "kismet.device.base.name_time" in d
        if has_src != has_time:
            errs.append("%s %s: name_source and name_time not together" % key)
        if has_src and (d["kismet.device.base.name_source"] != "dhcp" or not d.get("kismet.device.base.name")):
            errs.append("%s %s: name_source %r with name %r" % (key + (d["kismet.device.base.name_source"],
                d.get("kismet.device.base.name"))))
        if has_src and mode == "off":
            errs.append("%s %s: DHCP name with naming off" % key)

    checked = 0
    for phy, macs in expect.items():
        for m, e in macs.items():
            d = by.get((PHYS[phy], m))
            if e["absent"]:
                if d is not None:
                    errs.append("%s %s: should not be a device" % (phy, m))
                continue
            if d is None:
                errs.append("%s %s: no device" % (phy, m))
                continue
            checked += 1
            name = d.get("kismet.device.base.name", "")
            want = e[mode] or ""
            if name != want:
                errs.append("%s %s: name %r, want %r" % (phy, m, name, want))
            common = d.get("kismet.device.base.commonname", "")
            if common != (want or m):
                errs.append("%s %s: commonname %r, want %r" % (phy, m, common, want or m))
            dhcp = mode == "on" and e["dhcp"]
            src = d.get("kismet.device.base.name_source")
            if dhcp:
                t = d.get("kismet.device.base.name_time")
                if src != "dhcp" or not isinstance(t, int) or t <= 0:
                    errs.append("%s %s: name_source %r name_time %r, want dhcp and a time" % (phy, m, src, t))
            elif src is not None:
                errs.append("%s %s: name_source %r, want none" % (phy, m, src))

    for e in errs:
        print("FAIL " + e)
    print("check_names %s %s: %d devices, %d expected checked, %d failures" %
            (mode, sys.argv[3], len(devs), checked, len(errs)))
    return 1 if errs else 0

if __name__ == "__main__":
    sys.exit(main())
