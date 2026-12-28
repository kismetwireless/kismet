# SSID view endpoint test (phy/phy80211/ssids/views/ssids.json): a pcap of many beaconed,
# answered and probed SSIDs, the checks of the filters, sort and paging once it's read, and a
# poller that hits the endpoint with a regex and time filter while it's still being read.
# Usage: ssid_endpoint.py gen <pcap> [count rounds] | check <port> | poll <port> <seconds>
# Locally administered MACs and generic SSIDs only.  Every reply is parsed as strict UTF-8 JSON.
import base64, json, struct, sys, time, urllib.error, urllib.parse, urllib.request

T0 = 1_790_000_000
LATE = 1000           # seconds after T0 that the second half of the SSIDs is seen
COUNT = 3000
MULTI = range(2990, 3000)   # SSIDs advertised by 5 APs each, last in the capture
ROUNDS = 12
RATES = b"\x01\x08\x82\x84\x8b\x96\x0c\x12\x18\x24"

def mac(kind, n): return bytes([kind, 0, 0, (n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff])
def ssid(n): return b"ssidtest-%04d" % n

def mgmt(fc, a1, a2, a3, body, seq):
    return struct.pack("<BBH", fc, 0, 0) + a1 + a2 + a3 + struct.pack("<H", (seq & 0xfff) << 4) + body

def bss_body_ssid(s, seq):
    return struct.pack("<QHH", 1000 + seq, 100, 0x0001) + b"\x00" + bytes([len(s)]) + s + \
        RATES + b"\x03\x01\x06"

def bss_body(n, seq): return bss_body_ssid(ssid(n), seq)

SORTED = 26

def gen(path, count=COUNT, rounds=ROUNDS):
    # SSIDs first seen in reverse text order, so a sort by pointer can't pass as a sort by text
    frames = [(T0 - 1, mgmt(0x80, b"\xff" * 6, mac(0x02, 0x30000 + k), mac(0x02, 0x30000 + k),
        bss_body_ssid(b"zsort-%02d" % (SORTED - 1 - k), k), k)) for k in range(SORTED)]
    for r in range(rounds):
        for n in range(count):
            late = n >= count // 2
            t = (T0 + LATE if late else T0) + r
            aps = [mac(0x02, 0x10000 + n)]
            if n in MULTI:
                aps += [mac(0x02, 0x20000 + n * 8 + k) for k in range(4)]
            # A client only probes in its half, so it doesn't move an early group's time
            client = mac(0x06, n % 200 + (1000 if late else 0))
            for ap in aps:
                frames.append((t, mgmt(0x80, b"\xff" * 6, ap, ap, bss_body(n, r), r)))
            frames.append((t, mgmt(0x40, b"\xff" * 6, client, b"\xff" * 6,
                b"\x00" + bytes([len(ssid(n))]) + ssid(n) + RATES, r)))
            frames.append((t, mgmt(0x50, client, aps[0], aps[0], bss_body(n, r), r)))
    frames.sort(key=lambda f: f[0])
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 105))
        for i, (t, d) in enumerate(frames):
            f.write(struct.pack("<IIII", t, i % 1_000_000, len(d), len(d)) + d)

def strict(raw):
    return json.loads(raw.decode("utf-8", "strict"),
            parse_constant=lambda c: (_ for _ in ()).throw(ValueError(c)))

AUTH = "Basic " + base64.b64encode(b"sstest:sstest").decode()
FIELDS = ["dot11.ssidgroup.ssid", "dot11.ssidgroup.hash", "dot11.ssidgroup.last_time",
          "dot11.ssidgroup.advertising_devices_len", "dot11.ssidgroup.probing_devices_len",
          "dot11.ssidgroup.responding_devices_len"]

def post(port, cmd=None, vars=None, raw_json=None, path="phy/phy80211/ssids/views/ssids.json"):
    form = dict(vars or {})
    if raw_json is not None:
        form["json"] = raw_json
    elif cmd is not None:
        form["json"] = json.dumps(cmd)
    req = urllib.request.Request("http://127.0.0.1:%d/%s" % (port, path),
            data=urllib.parse.urlencode(form).encode(), method="POST",
            headers={"Authorization": AUTH, "Content-Type": "application/x-www-form-urlencoded"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()

def rows(port, cmd, vars=None):
    st, raw = post(port, cmd, vars)
    if st != 200:
        raise RuntimeError("status %d: %r" % (st, raw[:200]))
    return strict(raw)

def ours(rs): return [r for r in rs if r["dot11.ssidgroup.ssid"].startswith("ssidtest-")]

def check(port):
    bad = []
    def want(name, got, exp):
        if got != exp:
            bad.append("%s:%r!=%r" % (name, got, exp))

    # First request: the device counts must be current without an earlier serialization.
    # sort_dir is reversed on the server (known): asc gives the largest first.
    rs = rows(port, {"fields": FIELDS}, {"sort": "dot11.ssidgroup.advertising_devices_len", "sort_dir": "asc"})
    top = [r["dot11.ssidgroup.ssid"] for r in rs[:len(MULTI)]]
    want("sort_adv_len", sorted(top), sorted(ssid(n).decode() for n in MULTI))
    want("adv_len_5", {r["dot11.ssidgroup.advertising_devices_len"] for r in rs[:len(MULTI)]}, {5})

    rs = ours(rows(port, {"fields": FIELDS}))
    want("all", len(rs), COUNT)
    want("probing_len", {r["dot11.ssidgroup.probing_devices_len"] for r in rs}, {1})
    want("responding_len", {r["dot11.ssidgroup.responding_devices_len"] for r in rs}, {1})

    regex = [["dot11.ssidgroup.ssid", "^ssidtest-1"]]
    want("regex", len(rows(port, {"fields": FIELDS, "regex": regex})), 1000)
    # A pair on a field that isn't fixed matches on the copies; pairs are alternatives
    want("regex_copies", len(rows(port, {"fields": FIELDS,
        "regex": regex + [["dot11.ssidgroup.advertising_devices", "^zzz$"]]})), 1000)
    want("time", len(ours(rows(port, {"fields": FIELDS, "last_time": T0 + LATE // 2}))), COUNT // 2)
    want("regex_time", len(rows(port, {"fields": FIELDS, "regex": regex, "last_time": T0 + LATE // 2})), 500)
    want("search", len(ours(rows(port, {"fields": FIELDS}, {"search": "ssidtest-00"}))), 100)
    want("huge_negative", len(ours(rows(port, {"fields": FIELDS, "last_time": -(2 ** 63)}))), COUNT)

    # Sorted by time, newest first (reversed sort_dir again)
    rs = ours(rows(port, {"fields": FIELDS}, {"sort": "dot11.ssidgroup.last_time", "sort_dir": "asc"}))
    ts = [r["dot11.ssidgroup.last_time"] for r in rs]
    want("sort_time", ts == sorted(ts, reverse=True), True)

    # Sorted by SSID text both ways (interned strings, first seen in reverse order)
    zs = {"fields": FIELDS, "regex": [["dot11.ssidgroup.ssid", "^zsort-"]]}
    names = sorted("zsort-%02d" % k for k in range(SORTED))
    want("sort_ssid", [r["dot11.ssidgroup.ssid"] for r in rows(port, zs, {"sort": "dot11.ssidgroup.ssid"})], names)
    want("sort_ssid_rev", [r["dot11.ssidgroup.ssid"] for r in
        rows(port, zs, {"sort": "dot11.ssidgroup.ssid", "sort_dir": "asc"})], names[::-1])
    # The same with copies made for a regex pair on a field that isn't fixed
    zc = dict(zs, regex=zs["regex"] + [["dot11.ssidgroup.advertising_devices", "^zzz$"]])
    want("sort_ssid_copies", [r["dot11.ssidgroup.ssid"] for r in
        rows(port, zc, {"sort": "dot11.ssidgroup.ssid"})], names)

    # Paging
    pg = rows(port, {"fields": FIELDS, "regex": regex}, {"page": "2", "length": "100"})
    want("page_rows", len(pg["data"]), 100)
    want("page_last_row", pg["last_row"], 1000)
    want("page_last_page", pg["last_page"], 10)
    want("page_start", pg["data"][0]["dot11.ssidgroup.ssid"] if pg["data"] else None,
         rows(port, {"fields": FIELDS, "regex": regex})[200]["dot11.ssidgroup.ssid"])
    pg = rows(port, {"fields": FIELDS, "regex": regex}, {"page": "50", "length": "100"})
    want("page_past_end", len(pg["data"]), 100)

    # A device list in the detail endpoint
    h = rows(port, {"fields": FIELDS, "regex": [["dot11.ssidgroup.ssid", "^ssidtest-2995$"]]})
    if len(h) != 1:
        bad.append("detail_lookup")
    else:
        st, raw = post(port, path="phy/phy80211/ssids/by-hash/%d/ssid.json" % h[0]["dot11.ssidgroup.hash"])
        d = strict(raw) if st == 200 else {}
        want("detail_adv", len(d.get("dot11.ssidgroup.advertising_devices", [])), 5)

    # last_time takes integers in range only
    for v in ["1.5", "1e300", "\"abc\"", "null", "[1]", str(2 ** 63), str(2 ** 64), "-1e20"]:
        st, raw = post(port, raw_json='{"last_time": %s}' % v)
        want("last_time_%s" % v, st, 400)
    st, raw = post(port, cmd={"regex": [["dot11.ssidgroup.ssid", "("]]})
    want("bad_regex", st, 400)

    print(",".join(bad) or "-")

def poll(port, seconds):
    end = time.time() + seconds
    n = errors = 0
    regex = [["dot11.ssidgroup.ssid", "^ssidtest-(1|2)[0-9]*5$"]]
    variants = [
        ({"fields": FIELDS, "regex": regex, "last_time": T0 + LATE // 2},
         {"sort": "dot11.ssidgroup.advertising_devices_len", "sort_dir": "asc"}),
        ({"fields": FIELDS, "regex": regex}, {"page": "0", "length": "50", "sort": "dot11.ssidgroup.last_time"}),
        ({"fields": FIELDS, "last_time": T0}, {"search": "ssidtest-29"}),
        ({"regex": regex, "last_time": T0 + 1}, {}),
        # Paths that aren't the group's own fixed fields work on copies
        ({"fields": FIELDS, "regex": regex + [["dot11.ssidgroup.last_time", "^1"]]},
         {"sort": "dot11.ssidgroup.advertising_devices", "page": "1", "length": "20"}),
        ({"fields": FIELDS + ["dot11.ssidgroup.advertising_devices"]},
         {"search": "ssidtest-1", "sort": "dot11.ssidgroup.hash"}),
    ]
    while time.time() < end:
        cmd, vars = variants[n % len(variants)]
        try:
            st, raw = post(port, cmd, vars)
            if st != 200:
                errors += 1
            else:
                strict(raw)
        except Exception:
            errors += 1
        n += 1
    print("%d %d" % (n, errors))

if __name__ == "__main__":
    if sys.argv[1] == "gen":
        gen(sys.argv[2], *[int(a) for a in sys.argv[3:5]])
    elif sys.argv[1] == "check":
        check(int(sys.argv[2]))
    else:
        poll(int(sys.argv[2]), float(sys.argv[3]))
