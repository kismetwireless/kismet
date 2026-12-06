#!/usr/bin/env python3
# Replay the search test captures (search_pcaps.py) through a Kismet build and check the device
# list's plain search and text() filter over search_fields (Wi-Fi client DHCP hostnames and IP
# addresses, Ethernet names and addresses), IPv4 fields in filters and rules, the request limits
# and their errors, and strict JSON in every answer.  Takes about half a minute.
#
# Usage: run.py [--tree DIR] [--port N] [--keep] [--equiv-out FILE] [--equiv-only] [--dump FILE]
#        run.py --compare BASE.json CHANGE.json
#   --equiv-out writes the results of searches without search_fields, which must be the same
#   on a build without them; --equiv-only runs just those (for an older build); --compare
#   checks two such files against each other.
# Uses port 2622 (SEARCH_TEST_PORT) on 127.0.0.1 and no remote capture port or log files, so
# it can run next to a Kismet server; it refuses a port that is already listening.
import json, os, shutil, signal, socket, subprocess, sys, tempfile, time
import urllib.error, urllib.parse, urllib.request
import base64

HERE = os.path.dirname(os.path.abspath(__file__))
USER = PASS = "searchtest"

FIELDS = ["kismet.device.base.macaddr", "kismet.device.base.commonname"]
SEARCH_FIELDS = [
    "ethernet.device/ethernet.device.ipv4/ethernet.device.ip.address",
    "ethernet.device/ethernet.device.ipv6/ethernet.device.ip.address",
    "ethernet.device/ethernet.device.names/ethernet.device.name.name",
    "dot11.device/dot11.device.client_map/dot11.client.dhcp_host",
    "dot11.device/dot11.device.client_map/dot11.client.ipdata/kismet.common.ipdata.address",
]
CLIENT_IPDATA = "dot11.device/dot11.device.client_map/dot11.client.ipdata/kismet.common.ipdata."

# Searches without search_fields, over the columns a device list shows, for the comparison
# with a build that doesn't have them
EQUIV_FIELDS = ["kismet.device.base.macaddr", "kismet.device.base.commonname", "kismet.device.base.name",
                "kismet.device.base.manuf", "kismet.device.base.type", "kismet.device.base.phyname",
                "kismet.device.base.crypt", "kismet.device.base.channel", "kismet.device.base.tags"]
EQUIV_TERMS = ["02:00", "00:00:53", "e5", "search-test", "SEARCH", "Wi-Fi", "IEEE802.3", "IEEE802.11",
               "client", "AP", "Device", "a5:01", "c5", "x", "0", "1", "Unknown", "open", "none", "entity",
               "e0:0", "53", ":", "-", "wired", "wifi", "printer", "laptop", "203", "f0"]

failures = []


def ok(name):
    print("ok   " + name)


def fail(name, why):
    print("FAIL %s: %s" % (name, why))
    failures.append(name)


def strict(raw):
    def bad_const(c):
        raise ValueError("non-JSON constant " + c)
    return json.loads(raw.decode("utf-8", "strict"), parse_constant=bad_const)


class server:
    def __init__(self, tree, port, work, sources, extra=()):
        self.url = "http://127.0.0.1:%d" % port
        self.auth = "Basic " + base64.b64encode(("%s:%s" % (USER, PASS)).encode()).decode()
        home = os.path.join(work, "home")
        os.makedirs(home)
        self.log = os.path.join(work, "kismet.log")
        ov = os.path.join(work, "override.conf")
        with open(ov, "w") as f:
            # Scenario lines first: the first copy of a key wins
            for l in extra:
                f.write(l + "\n")
            f.write("httpd.bind_address=127.0.0.1\nhttpd.port=%d\nkismet.remote_capture.enabled=false\n" % port)
            f.write("logging.enabled=false\nhttpd.username=%s\nhttpd.password=%s\n" % (USER, PASS))
            f.write("kismet.helpers.path=%s\n" % tree)
        args = [os.path.join(tree, "kismet"), "-f", os.path.join(tree, "conf", "kismet.conf"),
                "--homedir", home, "--confdir", os.path.join(tree, "conf"), "--datadir", tree,
                "--no-ncurses", "--override", ov]
        for s in sources:
            args += ["-c", s]
        self.proc = subprocess.Popen(args, cwd=tree, stdout=open(self.log, "wb"), stderr=subprocess.STDOUT)

    def alive(self):
        return self.proc.poll() is None

    def req(self, path, body=None, form=None):
        # POST as the web UI's form posts do: json= plus any other variables
        data = None
        if body is not None or form:
            f = dict(form or {})
            if body is not None:
                f["json"] = json.dumps(body)
            data = urllib.parse.urlencode(f).encode()
        r = urllib.request.Request(self.url + path, data=data, headers={"Authorization": self.auth})
        try:
            with urllib.request.urlopen(r, timeout=60) as resp:
                return resp.status, resp.read()
        except urllib.error.HTTPError as e:
            return e.code, e.read()

    def stop(self):
        if self.alive():
            self.proc.send_signal(signal.SIGTERM)
            try:
                self.proc.wait(60)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
                return False
        return True


def wait_up(srv):
    for i in range(60):
        if not srv.alive():
            return False
        try:
            code, _ = srv.req("/system/status.json")
            if code == 200:
                return True
        except (urllib.error.URLError, ConnectionError, socket.timeout):
            pass
        time.sleep(1)
    return False


def ip_text(v):
    return "%d.%d.%d.%d" % ((v >> 24) & 255, (v >> 16) & 255, (v >> 8) & 255, v & 255)


def ip_int(s):
    a = [int(x) for x in s.split(".")]
    return (a[0] << 24) | (a[1] << 16) | (a[2] << 8) | a[3]


def devices(srv, name, body, form=None, view="all"):
    """The MACs of the devices a request returns, or None after reporting a failure"""
    code, raw = srv.req("/devices/views/%s/devices.json" % view, body, form)
    if code != 200:
        fail(name, "HTTP %d: %r" % (code, raw[:200]))
        return None
    try:
        d = strict(raw)
    except ValueError as e:
        fail(name, "not strict JSON: %s" % e)
        return None
    if isinstance(d, dict):
        d = d.get("data", [])
    return sorted(x.get("kismet.device.base.macaddr", "?").lower() for x in d)


def expect(srv, name, body, want, form=None, view="all"):
    got = devices(srv, name, body, form, view)
    if got is None:
        return
    want = sorted(want)
    if got == want:
        ok(name)
    else:
        fail(name, "got %s, want %s" % (got, want))


def ready(srv, m):
    # Every device is in, and W1's client records hold their addresses
    got = devices(srv, "load", {"fields": FIELDS + ["dot11.device/dot11.device.client_map"]})
    if got is None:
        return False
    want = [m[k] for k in ("w1", "w2", "w3", "w4", "e1", "e2", "e3", "e4")]
    return all(w in got for w in want) and stored(srv, m, quiet=True)


def stored(srv, m, quiet=False):
    code, raw = srv.req("/devices/views/all/devices.json",
            {"fields": FIELDS + ["dot11.device/dot11.device.client_map"]}, {"search": m["w1"]})
    if code != 200:
        return False
    recs = {}
    for d in strict(raw):
        if d.get("kismet.device.base.macaddr", "").lower() != m["w1"]:
            continue
        for bssid, c in (d.get("dot11.device.client_map") or {}).items():
            ipd = c.get("dot11.client.ipdata")
            if isinstance(ipd, dict):
                recs[bssid.lower()] = {k: ipd.get("kismet.common.ipdata." + k, 0) for k in ("address", "netmask", "gateway")}
    a1, a2 = recs.get(m["ap1"]), recs.get(m["ap2"])
    good = (a1 is not None and a2 is not None and ip_text(a1["address"]) == m["w1_ap1_ip"] and
            ip_text(a1["netmask"]) == m["w1_ap1_mask"] and ip_text(a1["gateway"]) == m["w1_ap1_gw"] and
            ip_text(a2["address"]) == m["w1_ap2_ip"])
    if not quiet:
        if good:
            ok("stored Wi-Fi client addresses read back as the replayed DHCP ACK and UDP carry them")
        else:
            fail("stored Wi-Fi client addresses", "client records %s" % recs)
    return good


def error_case(srv, name, body, want_text, form=None):
    code, raw = srv.req("/devices/views/all/devices.json", body, form)
    text = raw.decode("utf-8", "replace")
    # The fixed error, alone: no device rows after it
    if code == 400 and text == want_text + "\n":
        ok(name)
    else:
        fail(name, "HTTP %d: %r" % (code, text[:300]))


def equiv_searches(srv):
    out = {}
    for t in EQUIV_TERMS:
        got = devices(srv, "equivalence search %r" % t, {"fields": EQUIV_FIELDS}, {"search": t})
        out[t] = got
        got = devices(srv, "equivalence text() %r" % t,
                {"fields": EQUIV_FIELDS, "filter": "text(%s)" % json.dumps(t)})
        out["text:" + t] = got
    return out


def checks(srv, m):
    stored(srv, m)

    # Plain search and text(): what each finds with the search fields, and nothing without them
    cases = [
        ("wifi-laptop", [m["w1"]]), ("WIFI-LAPTOP-ONE", [m["w1"]]), ("198.51.100.21", [m["w1"]]),
        ("198.51.100.2", [m["w1"]]), ("198.51.100.99", [m["w1"]]), ("192.0.2.77", [m["w2"]]),
        ("wifi-phone", [m["w2"]]), ("wifi-evil", [m["w3"]]), ("wired-printer", [m["e1"]]),
        ("192.0.2.50", [m["e1"]]), ("203.0.113.60", [m["e2"]]), ("wired-nas-two", [m["e2"]]),
        ("2001:db8::5:1", [m["e2"]]), ("192.0.2.200", [m["e4"]]), ("wired-evil", [m["e3"]]),
        ("no-such-name", []),
    ]
    for term, want in cases:
        expect(srv, "search %r with search_fields" % term, {"fields": FIELDS, "search_fields": SEARCH_FIELDS},
                want, {"search": term})
        expect(srv, "text(%r) with search_fields" % term,
                {"fields": FIELDS, "search_fields": SEARCH_FIELDS, "filter": "text(%s)" % json.dumps(term)}, want)
        expect(srv, "search %r without search_fields" % term, {"fields": FIELDS}, [], {"search": term})
        expect(srv, "text(%r) without search_fields" % term,
                {"fields": FIELDS, "filter": "text(%s)" % json.dumps(term)}, [])

    # Search fields alone, with no fields to return beyond the default record
    expect(srv, "search with search_fields and no fields", {"search_fields": SEARCH_FIELDS,
            "fields": ["kismet.device.base.macaddr"]}, [m["w2"]], {"search": "wifi-phone"})

    # IPv4 fields in filters: as text with strings, as numbers with numbers
    expect(srv, "filter client address == text", {"fields": FIELDS,
            "filter": CLIENT_IPDATA + 'address == "198.51.100.21"'}, [m["w1"]])
    expect(srv, "filter client address == integer", {"fields": FIELDS,
            "filter": CLIENT_IPDATA + "address == %d" % ip_int("198.51.100.21")}, [m["w1"]])
    expect(srv, "filter client address startswith", {"fields": FIELDS,
            "filter": CLIENT_IPDATA + 'address startswith "192.0.2."'}, [m["w2"]])
    expect(srv, "filter client address in", {"fields": FIELDS,
            "filter": CLIENT_IPDATA + 'address in ["192.0.2.77", "198.51.100.99"]'}, [m["w1"], m["w2"]])
    expect(srv, "filter client netmask == text", {"fields": FIELDS,
            "filter": CLIENT_IPDATA + 'netmask == "255.255.255.0"'}, [m["w1"]])
    expect(srv, "filter client gateway == text", {"fields": FIELDS,
            "filter": CLIENT_IPDATA + 'gateway == "198.51.100.1"'}, [m["w1"]])
    expect(srv, "filter Ethernet address == text", {"fields": FIELDS,
            "filter": 'ethernet.device/ethernet.device.ipv4/ethernet.device.ip.address == "192.0.2.50"'}, [m["e1"]])
    expect(srv, "filter Wi-Fi hostname icontains", {"fields": FIELDS,
            "filter": 'dot11.device/dot11.device.client_map/dot11.client.dhcp_host icontains "PHONE"'}, [m["w2"]])

    # Phy views and the legacy datatables request
    expect(srv, "Wi-Fi view finds a Wi-Fi hostname", {"fields": FIELDS, "search_fields": SEARCH_FIELDS},
            [m["w1"]], {"search": "wifi-laptop"}, "phy-IEEE802.11")
    expect(srv, "Wi-Fi view has no Ethernet names", {"fields": FIELDS, "search_fields": SEARCH_FIELDS},
            [], {"search": "wired-printer"}, "phy-IEEE802.11")
    expect(srv, "Ethernet view finds an Ethernet name", {"fields": FIELDS, "search_fields": SEARCH_FIELDS},
            [m["e1"]], {"search": "wired-printer"}, "phy-IEEE802.3")
    expect(srv, "Ethernet view text() finds an IPv6 address", {"fields": FIELDS, "search_fields": SEARCH_FIELDS,
            "filter": 'text("2001:db8::5")'}, [m["e2"]], None, "phy-IEEE802.3")
    code, raw = srv.req("/devices/views/all/devices.json",
            {"fields": FIELDS, "search_fields": SEARCH_FIELDS, "datatable": True},
            {"search[value]": "wifi-phone", "start": "0", "length": "50", "draw": "3"})
    try:
        d = strict(raw)
        macs = sorted(x["kismet.device.base.macaddr"].lower() for x in d["data"])
        if code == 200 and d.get("draw") == 3 and d.get("recordsFiltered") == 1 and macs == [m["w2"]]:
            ok("legacy datatable search with search_fields")
        else:
            fail("legacy datatable search", "HTTP %d draw %s filtered %s %s" % (code, d.get("draw"),
                d.get("recordsFiltered"), macs))
    except (ValueError, KeyError, TypeError) as e:
        fail("legacy datatable search", "HTTP %d: %s %r" % (code, e, raw[:200]))
    code, raw = srv.req("/devices/views/all/devices.json",
            {"fields": FIELDS, "search_fields": SEARCH_FIELDS}, {"search": "wifi", "page": "0", "length": "1"})
    try:
        d = strict(raw)
        if code == 200 and d.get("last_row") == 3 and len(d.get("data", [])) == 1:
            ok("paged search with search_fields counts every match")
        else:
            fail("paged search", "HTTP %d last_row %s rows %d" % (code, d.get("last_row"), len(d.get("data", []))))
    except (ValueError, TypeError, AttributeError) as e:
        fail("paged search", "HTTP %d: %s" % (code, e))

    # More than 64 fields: the search fields still reach text()
    many = ["kismet.device.base.macaddr"] + ["search.test.unknown.%d" % i for i in range(69)]
    expect(srv, "text() with 70 fields keeps the search fields", {"fields": many, "search_fields": SEARCH_FIELDS,
            "filter": 'text("wifi-laptop")'}, [m["w1"]])

    # An unknown search field matches nothing; a 4096-byte term is fine
    expect(srv, "unknown search field", {"fields": FIELDS, "search_fields": ["no.such.field/at.all"]},
            [], {"search": "wifi-laptop"})
    expect(srv, "4096-byte search term", {"fields": FIELDS, "search_fields": SEARCH_FIELDS}, [], {"search": "q" * 4096})

    # Limits: fixed errors, nothing echoed, no rows
    error_case(srv, "33 search fields", {"fields": FIELDS, "search_fields": ["f%d" % i for i in range(33)]},
            "Invalid request: search_fields takes at most 32 fields", {"search": "x"})
    error_case(srv, "513-byte search field", {"fields": FIELDS, "search_fields": ["<" + "a" * 512]},
            "Invalid request: search_fields names must be 1 to 512 bytes", {"search": "x"})
    error_case(srv, "empty search field", {"fields": FIELDS, "search_fields": [""]},
            "Invalid request: search_fields names must be 1 to 512 bytes")
    error_case(srv, "non-string search field", {"fields": FIELDS, "search_fields": ["ok", 5]},
            "Invalid request: search_fields must be a list of field names")
    error_case(srv, "search_fields not a list", {"fields": FIELDS, "search_fields": "<script>"},
            "Invalid request: search_fields must be a list of field names")
    error_case(srv, "search_fields an object", {"fields": FIELDS, "search_fields": {"a": "b"}},
            "Invalid request: search_fields must be a list of field names")
    error_case(srv, "4097-byte search term", {"fields": FIELDS, "search_fields": SEARCH_FIELDS},
            "Invalid request: search is longer than 4096 bytes", {"search": "q" * 4097})
    error_case(srv, "4097-byte legacy search term", {"fields": FIELDS, "datatable": True},
            "Invalid request: search is longer than 4096 bytes", {"search[value]": "q" * 4097})
    code, raw = srv.req("/devices/views/all/devices.json", {"fields": [5]}, {"search": "x"})
    text = raw.decode("utf-8", "replace")
    if code == 400 and text.startswith("Invalid request: ") and text.count("\n") == 1:
        ok("non-string field: 400 and no rows")
    else:
        fail("non-string field", "HTTP %d: %r" % (code, text[:200]))
    code, raw = srv.req("/devices/views/all/devices.json", {"fields": [["a", 5]]})
    text = raw.decode("utf-8", "replace")
    if code == 400 and text.startswith("Invalid request: ") and text.count("\n") == 1:
        ok("non-string rename: 400 and no rows")
    else:
        fail("non-string rename", "HTTP %d: %r" % (code, text[:200]))

    # Hostile hostnames come back as strict JSON
    for term, who in (("wifi-evil", "w3"), ("wired-evil", "e3")):
        code, raw = srv.req("/devices/views/all/devices.json", {"fields": FIELDS + [
            "dot11.device/dot11.device.client_map", "ethernet.device/ethernet.device.names"],
            "search_fields": SEARCH_FIELDS}, {"search": term})
        try:
            d = strict(raw)
            if code == 200 and [x["kismet.device.base.macaddr"].lower() for x in d] == [m[who]]:
                ok("hostile %s hostname found, output strict JSON" % who)
            else:
                fail("hostile %s hostname" % who, "HTTP %d %d rows" % (code, len(d)))
        except (ValueError, KeyError, TypeError) as e:
            fail("hostile %s hostname" % who, "not strict JSON: %s" % e)
    code, raw = srv.req("/devices/views/all/devices.json")
    try:
        strict(raw)
        ok("full device list is strict JSON") if code == 200 else fail("full device list", "HTTP %d" % code)
    except ValueError as e:
        fail("full device list", "not strict JSON: %s" % e)

    rules(srv, m)


def rule_matching(srv, name):
    code, raw = srv.req("/devices/rules/rules.json")
    if code != 200:
        return None
    for r in strict(raw).get("kismet.devicerules.rules", []):
        if r.get("kismet.devicerules.rule.name") == name:
            return r.get("kismet.devicerules.rule.matching", 0)
    return None


def wait_matching(srv, name, want):
    for i in range(30):
        if rule_matching(srv, name) == want:
            return True
        time.sleep(1)
    return False


def rules(srv, m):
    with open(srv.log, "rb") as f:
        log = f.read().decode("utf-8", "replace")
    if "not loaded" in log:
        fail("configured integer address rule", "rules not loaded: " +
                [l for l in log.splitlines() if "not loaded" in l][0][:200])
    elif wait_matching(srv, "ipint", 1):
        ok("configured rule comparing an address to an integer loads and matches")
    else:
        fail("configured integer address rule", "matching %s" % rule_matching(srv, "ipint"))

    text_rule = 'rule iptext { when %saddress == "198.51.100.21" tag "iptext" }' % CLIENT_IPDATA
    code, raw = srv.req("/devices/rules/set.cmd", {"rules": text_rule})
    try:
        d = strict(raw)
    except ValueError:
        d = {}
    if code == 200 and d.get("ok") is True and wait_matching(srv, "iptext", 1) and rule_matching(srv, "ipint") == 1:
        ok("rules set through the API compare the address as text; configured rules stay")
    else:
        fail("API rule", "HTTP %d %r, iptext %s, ipint %s" % (code, raw[:200], rule_matching(srv, "iptext"),
            rule_matching(srv, "ipint")))


def port_free(port):
    with socket.socket() as s:
        return s.connect_ex(("127.0.0.1", port)) != 0


def main():
    a = sys.argv[1:]
    if a[:1] == ["--compare"]:
        b, c = (json.load(open(p)) for p in a[1:3])
        diff = [k for k in sorted(set(b) | set(c)) if b.get(k) != c.get(k)]
        for k in diff:
            print("FAIL equivalence %r: base %s change %s" % (k, b.get(k), c.get(k)))
        print("equivalence: %d searches, %d differ" % (len(set(b) | set(c)), len(diff)))
        sys.exit(1 if diff or not b else 0)

    tree = os.path.abspath(os.path.join(HERE, "..", ".."))
    port = int(os.environ.get("SEARCH_TEST_PORT", "2622"))
    keep = equiv_only = False
    equiv_out = dump = None
    i = 0
    while i < len(a):
        if a[i] == "--tree" and i + 1 < len(a):
            tree = os.path.abspath(a[i + 1])
            i += 2
        elif a[i] == "--port" and i + 1 < len(a):
            port = int(a[i + 1])
            i += 2
        elif a[i] == "--equiv-out" and i + 1 < len(a):
            equiv_out = a[i + 1]
            i += 2
        elif a[i] == "--dump" and i + 1 < len(a):
            dump = a[i + 1]
            i += 2
        elif a[i] == "--keep":
            keep = True
            i += 1
        elif a[i] == "--equiv-only":
            equiv_only = True
            i += 1
        else:
            sys.exit("usage: run.py [--tree DIR] [--port N] [--keep] [--equiv-out FILE] [--equiv-only] [--dump FILE]")

    if not port_free(port):
        sys.exit("port %d is already listening; set SEARCH_TEST_PORT" % port)

    work = tempfile.mkdtemp(prefix="kismet-search-test-")
    print("work dir: %s" % work if keep else "", end="\n" if keep else "")
    try:
        man = os.path.join(work, "man.json")
        subprocess.run([sys.executable, "-I", os.path.join(HERE, "search_pcaps.py"), os.path.join(work, "wifi.pcap"),
            os.path.join(work, "wire.pcap"), man], check=True)
        m = json.load(open(man))
        rule = "device_rules.rule=ipint { when %saddress == %d tag \"ipint\" }" % (CLIENT_IPDATA, ip_int(m["w1_ap1_ip"]))
        srv = server(tree, port, os.path.join(work, "srv"),
                [os.path.join(work, "wifi.pcap") + ":name=wifi,type=pcapfile,realtime=false",
                 os.path.join(work, "wire.pcap") + ":name=wire,type=pcapfile,realtime=false"],
                [] if equiv_only else [rule])
        try:
            if not wait_up(srv):
                fail("startup", "Kismet did not start: " + open(srv.log, "rb").read()[-500:].decode("utf-8", "replace"))
            else:
                for i in range(60):
                    if ready(srv, m):
                        break
                    time.sleep(1)
                else:
                    fail("replay", "devices or client addresses missing after 60 s")
                if equiv_out:
                    with open(equiv_out, "w") as f:
                        json.dump(equiv_searches(srv), f, indent=0, sort_keys=True)
                if not equiv_only:
                    checks(srv, m)
                if dump:
                    code, raw = srv.req("/devices/views/all/devices.json")
                    with open(dump, "wb") as f:
                        f.write(raw)
                if not srv.alive():
                    fail("server", "exited during the tests")
        finally:
            if not srv.stop():
                fail("shutdown", "Kismet did not stop within 60 s of SIGTERM")
            elif srv.proc.returncode not in (0, -signal.SIGTERM):
                fail("shutdown", "exit code %s" % srv.proc.returncode)
            with open(srv.log, "rb") as f:
                for l in f.read().decode("utf-8", "replace").splitlines():
                    # A helper still reading when the server stops says it lost the pipe
                    if "closed read pipe" in l:
                        continue
                    if "FATAL" in l or "Uncaught" in l or "lock order" in l.lower():
                        fail("server log", l[:200])
    finally:
        if not keep:
            shutil.rmtree(work, ignore_errors=True)

    print("FAIL (%d)" % len(failures) if failures else "PASS")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
