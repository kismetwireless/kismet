# Check inherited DHCP names against link_pcaps.py's manifest after link_run.sh replayed the
# captures.  Usage:
#   check_link_names.py <manifest.json> on|off <devices.json> <edges.json> <status.json> <history.json>
#   check_link_names.py <manifest.json> expire <devices.json> <edges.json> <status.json>
#   check_link_names.py <manifest.json> on|off kismetdb <file.kismet>
# The JSON files are raw REST bodies (/devices/views/all/devices.json, /entities/edges.json,
# /entities/status.json); history.json is link_run.sh's record of every (name, source) each MAC
# showed while the captures played.  Everything is parsed strictly (UTF-8, no NaN, no duplicate
# keys).  Exit 1 on any miss.
import json, sqlite3, sys

WIFI, WIRED = "IEEE802.11", "IEEE802.3"
SRC = "kismet.device.base.name_source"
TIME = "kismet.device.base.name_time"
NAME = "kismet.device.base.name"

def strict(raw):
    def no_dupes(pairs):
        d = {}
        for k, v in pairs:
            if k in d:
                raise ValueError("duplicate key " + k)
            d[k] = v
        return d
    def bad(c):
        raise ValueError("non-finite number " + c)
    return json.loads(raw.decode("utf-8", "strict"), object_pairs_hook=no_dupes, parse_constant=bad)

def load(path):
    with open(path, "rb") as f:
        return strict(f.read())

def from_kismetdb(path):
    db = sqlite3.connect("file:%s?mode=ro" % path, uri=True)
    return [strict(b if isinstance(b, bytes) else b.encode("utf-8")) for (b,) in db.execute("SELECT device FROM devices")]

errs = []

def fail(msg):
    errs.append(msg)

def index(devs):
    by = {}
    for d in devs:
        key = (d.get("kismet.device.base.phyname"), d.get("kismet.device.base.macaddr", "").upper())
        by[key] = d
        src = d.get(SRC)
        if (src is None) != (TIME not in d):
            fail("%s %s: name_source and name_time not together" % key)
        if src is not None:
            t = d.get(TIME)
            if src not in ("dhcp", "linked_dhcp") or not d.get(NAME) or not isinstance(t, int) or t <= 0:
                fail("%s %s: name_source %r name_time %r name %r" % (key + (src, t, d.get(NAME))))
            if src == "linked_dhcp" and key[0] != WIFI:
                fail("%s %s: inherited name on a non-Wi-Fi record" % key)
    return by

def check_names(man, mode, by, history=None):
    checked = 0
    for m, e in man["expect"].items():
        d = by.get((WIFI, m))
        if d is None:
            fail("wifi %s: no device" % m)
            continue
        checked += 1
        name, src = e[mode]
        got = (d.get(NAME, ""), d.get(SRC))
        if got != (name or "", src):
            fail("wifi %s: name %r source %r, want %r %r" % (m, got[0], got[1], name or "", src))

        user = d.get("kismet.device.base.username", "")
        if e["user"] and user != e["user"]:
            fail("wifi %s: username %r, want %r" % (m, user, e["user"]))
        common = d.get("kismet.device.base.commonname", "")
        want_common = user or name or m
        if common != want_common:
            fail("wifi %s: commonname %r, want %r" % (m, common, want_common))

        # An inherited name carries the Ethernet record's name time
        w = by.get((WIRED, m))
        if w is None:
            fail("wired %s: no device" % m)
            continue
        if (w.get(NAME), w.get(SRC)) != (e["wired"], "dhcp"):
            fail("wired %s: name %r source %r, want %r dhcp" % (m, w.get(NAME), w.get(SRC), e["wired"]))
        if src == "linked_dhcp" and d.get(TIME) != w.get(TIME):
            fail("wifi %s: name_time %r, the Ethernet record's is %r" % (m, d.get(TIME), w.get(TIME)))

        if history is not None:
            seen = [tuple(x) for x in history.get(m, [])]
            if mode == "on" and e["ever"] and tuple(e["ever"]) not in seen:
                fail("wifi %s: never showed %r; saw %r" % (m, e["ever"], seen))
            # Records below the threshold or APs never show an inherited name, even for a moment
            if mode == "on" and e["on"] == [None, None] and not e["ever"] and \
                    any(s == "linked_dhcp" for _, s in seen):
                fail("wifi %s: inherited a name it shouldn't: %r" % (m, seen))
            if mode == "off" and any(s == "linked_dhcp" for _, s in seen):
                fail("wifi %s: inherited a name with entity.names.enabled off: %r" % (m, seen))
    return checked

def check_edges(man, edges, macs):
    by = {}
    for e in edges["kismet.entity.edges"]:
        by.setdefault(e["kismet.entity.edge.macaddr"].upper(), []).append(e)
    for m in macs:
        want = man["expect"][m]
        es = by.get(m, [])
        if len(es) != 1:
            fail("edge %s: %d edges" % (m, len(es)))
            continue
        e = es[0]
        got = (e["kismet.entity.edge.confidence"], e["kismet.entity.edge.wifi_kind"], e["kismet.entity.edge.linked"])
        if got != (want["confidence"], want["kind"], 1):
            fail("edge %s: confidence, kind, linked %r, want %r" % (m, got, (want["confidence"], want["kind"], 1)))

def status_field(st, f):
    return st.get("kismet.entity.status." + f)

def main():
    a = sys.argv[1:]
    if len(a) < 3 or a[1] not in ("on", "off", "expire"):
        sys.exit(__doc__ if __doc__ else "bad usage")
    man = json.load(open(a[0]))
    mode = a[1]

    if a[2] == "kismetdb":
        by = index(from_kismetdb(a[3]))
        n = check_names(man, mode, by)
        what = "kismetdb"
    elif mode == "expire":
        by = index(load(a[2]))
        edges, st = load(a[3]), load(a[4])
        m, name = man["expire"]["wifi"], man["expire"]["name"]
        d = by.get((WIFI, m))
        if d is None:
            fail("expire wifi %s: no device" % m)
        elif (d.get(NAME), d.get(SRC)) != (name, "linked_dhcp"):
            fail("expire wifi %s: name %r source %r, want %r linked_dhcp" % (m, d.get(NAME), d.get(SRC), name))
        if (WIRED, m) in by:
            fail("expire wired %s: still a device" % m)
        if any(e["kismet.entity.edge.macaddr"].upper() == m for e in edges["kismet.entity.edges"]):
            fail("expire %s: link still listed" % m)
        if status_field(st, "names_set") != 1 or status_field(st, "names_cleared") != 0:
            fail("expire status: names_set %r names_cleared %r, want 1 and 0" %
                    (status_field(st, "names_set"), status_field(st, "names_cleared")))
        n = 1
        what = "REST"
    else:
        by = index(load(a[2]))
        edges, st, hist = load(a[3]), load(a[4]), load(a[5])
        n = check_names(man, mode, by, hist)
        check_edges(man, edges, man["expect"].keys())
        if mode == "on":
            inherited_ever = sum(1 for e in man["expect"].values()
                    if e["on"][1] == "linked_dhcp" or (e["ever"] and e["ever"][1] == "linked_dhcp"))
            # wchg-one and wchg-two are two sets for one record
            if status_field(st, "names_set") < inherited_ever + 1:
                fail("status: names_set %r, want at least %d" % (status_field(st, "names_set"), inherited_ever + 1))
            if status_field(st, "names_cleared") != 2:
                fail("status: names_cleared %r, want 2" % status_field(st, "names_cleared"))
            if status_field(st, "link_name_min_confidence") != 80:
                fail("status: link_name_min_confidence %r" % status_field(st, "link_name_min_confidence"))
        else:
            for f in ("names_set", "names_cleared", "link_name_min_confidence"):
                if status_field(st, f) != 0:
                    fail("status: %s %r with entity.names.enabled off" % (f, status_field(st, f)))
        what = "REST"

    for e in errs:
        print("FAIL " + e)
    print("check_link_names %s %s: %d devices, %d Wi-Fi expectations, %d failures" % (mode, what, len(by), n, len(errs)))
    return 1 if errs else 0

if __name__ == "__main__":
    sys.exit(main())
