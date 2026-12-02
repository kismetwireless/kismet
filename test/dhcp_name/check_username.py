# Set and clear user names over the REST API on devices from the DHCP name captures, and check
# the name each device is listed under (kismet.device.base.commonname) after every step: a user
# name while one is set, else the device's name (a DHCP name included), else its MAC.
#
# Usage: check_username.py <url> <user:pass> first|restore <state.json>
#   first:   picks a device named from DHCP on each phy, one with a name of its own (the AP) and
#            one with none; sets a user name on each and clears it; sets a second one on the AP;
#            writes the picks and the names they should keep to state.json
#   restore: run on a server restarted with the same home dir (names restored from
#            devicetracker.db3): the cleared names show the device or MAC name again and the AP
#            keeps its user name; then a user name set and cleared again on a DHCP-named device
import base64, json, sys, urllib.parse, urllib.request

url, creds, mode, state_path = sys.argv[1:5]
auth = base64.b64encode(creds.encode()).decode()
failed = []

def call(path, form=None):
    data = urllib.parse.urlencode(form).encode() if form is not None else None
    req = urllib.request.Request(url + path, data=data, headers={"Authorization": "Basic " + auth})
    with urllib.request.urlopen(req, timeout=30) as r:
        return r.read()

def device(key):
    return json.loads(call("/devices/by-key/%s/device.json" % key).decode("utf-8", "strict"))

def set_name(key, name):
    call("/devices/by-key/%s/set_name.cmd" % key, {"json": json.dumps({"username": name})})

def expect(key, label, step, common, user=None):
    d = device(key)
    got = d.get("kismet.device.base.commonname")
    ok = got == common
    if user is not None:
        ok = ok and d.get("kismet.device.base.username") == user
    print("%s %s %s: commonname %r, want %r" % ("ok  " if ok else "FAIL", label, step, got, common))
    if not ok:
        failed.append("%s %s" % (label, step))
    return d

def fallback(d):
    # What the list shows without a user name
    return d.get("kismet.device.base.name") or d["kismet.device.base.macaddr"]

def pick(devs):
    picks = {}
    for d in sorted(devs, key=lambda d: (d["kismet.device.base.phyname"], d["kismet.device.base.macaddr"])):
        phy = d["kismet.device.base.phyname"]
        name = d.get("kismet.device.base.name", "")
        if d.get("kismet.device.base.name_source") == "dhcp":
            picks.setdefault("dhcp-" + phy, d)
        elif name and phy == "IEEE802.11":
            picks.setdefault("ssid", d)
        elif not name:
            picks.setdefault("noname", d)
    return picks

if mode == "first":
    devs = json.loads(call("/devices/views/all/devices.json").decode("utf-8", "strict"))
    picks = pick(devs)
    for need in ("dhcp-IEEE802.3", "dhcp-IEEE802.11", "ssid", "noname"):
        if need not in picks:
            failed.append("no %s device" % need)
    state = {}
    for label, d in sorted(picks.items()):
        key = d["kismet.device.base.key"]
        want = fallback(d)
        expect(key, label, "before", want)
        set_name(key, "ut-one")
        expect(key, label, "set", "ut-one", "ut-one")
        set_name(key, "")
        after = expect(key, label, "cleared", want, "")
        if label.startswith("dhcp-") and after.get("kismet.device.base.name_source") != "dhcp":
            failed.append("%s lost its name source" % label)
        keep = ""
        if label == "ssid":
            set_name(key, "ut-later")
            expect(key, label, "set again", "ut-later", "ut-later")
            keep = "ut-later"
        state[label] = {"key": key, "fallback": want, "user": keep}
    json.dump(state, open(state_path, "w"))
elif mode == "restore":
    state = json.load(open(state_path))
    for label, s in sorted(state.items()):
        expect(s["key"], label, "restored", s["user"] or s["fallback"], s["user"])
    for label in ("dhcp-IEEE802.3", "dhcp-IEEE802.11"):
        if label not in state:
            continue
        s = state[label]
        set_name(s["key"], "ut-again")
        expect(s["key"], label, "set after restore", "ut-again", "ut-again")
        set_name(s["key"], "")
        expect(s["key"], label, "cleared after restore", s["fallback"], "")
else:
    sys.exit("unknown mode " + mode)

if failed:
    print("FAIL username: " + ", ".join(failed))
    sys.exit(1)
print("PASS username " + mode)
