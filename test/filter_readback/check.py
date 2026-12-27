# Sets and removes class and packet filter MACs through the REST API and reads every filter
# back after each change, in each serializer, checking that the server stays up and that the
# output strict-parses to exactly the entries set, the phy-wide '*' entries (from the config
# and over REST) included.  A set or remove with one bad entry, and a set_default with an
# unknown value, must be a 400 that changes nothing.  Then sets, removes, toggles the packet
# filter defaults and reads from several threads at once while a pcapfile source replays data
# frames, counting the packets the source received.  Last, a second pcapfile replay through a
# kismetdb packet filter that blocks the phy with '*' and passes one address must log only that
# address.  Run by run.sh; synthetic, locally administered MACs only.
#
# Usage: python3 -I check.py URL USER PASSWORD PCAP STARPCAP LOGDIR

import base64
import glob
import json
import os
import sqlite3
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

URL, USER, PASSWORD, PCAP, STAR_PCAP, LOGDIR = sys.argv[1:7]
AUTH = "Basic " + base64.b64encode(f"{USER}:{PASSWORD}".encode()).decode()
PHYS = ["IEEE802.11", "testphy"]
BLOCKS = ["source", "destination", "network", "other", "any"]
SERIALIZERS = ["json", "prettyjson", "ekjson", "itjson", "tjson"]
MASKED = ("06:00:00:00:00:00/FF:FF:FF:00:00:00", "06:00:00:00:00:00")
MASKED_STAR = ("0A:00:00:00:00:00*FF:FF:00:00:00:00", "0A:00:00:00:00:00")
WIDE = "*"
# The '*' lines run.sh puts in the config: (filter id, phy, block, value)
CONFIG_WIDE = [("kismetdb_devices", "cfgphy", None, 0), ("kismetdb_packets", "cfgphy", "any", 1),
               ("dot11_content", "IEEE802.11", "any", 0)]
# The second replay (run.sh): stations 02:00:00:5B:01:00..07, STAR_FRAMES frames in all
STAR_PASSED = "02:00:00:5B:01:03"
STAR_FRAMES = 400

failures = 0


def fail(what):
    global failures
    failures += 1
    print(f"FAIL {what}")


def request(path, form=None, timeout=10):
    data = urllib.parse.urlencode(form).encode() if form is not None else None
    req = urllib.request.Request(URL + path, data=data, headers={"Authorization": AUTH})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def no_dupes(pairs):
    d = {}
    for k, v in pairs:
        if k in d:
            raise ValueError(f"duplicate key {k}")
        d[k] = v
    return d


def bad_constant(c):
    raise ValueError(f"non-JSON constant {c}")


def strict(body):
    return json.loads(body.decode("utf-8"), object_pairs_hook=no_dupes, parse_constant=bad_constant)


def strict_ordered(body):
    # Keys in document order, to check the filter maps come out sorted
    return json.loads(body.decode("utf-8"), object_pairs_hook=lambda p: p, parse_constant=bad_constant)


class target:
    def __init__(self, kind, fid, blocks):
        self.kind, self.fid, self.blocks = kind, fid, blocks
        # model[(phy, block)][mac] = value; the phy-wide entries as wide[(phy, block)] = value
        self.model = {}
        self.wide = {}
        for f, phy, block, v in CONFIG_WIDE:
            if f == fid:
                self.model.setdefault((phy, block), {})
                self.wide[(phy, block)] = v

    def base(self, phy, block):
        if self.kind == "class":
            return f"/filters/class/{self.fid}/{phy}"
        return f"/filters/packet/{self.fid}/{phy}/{block}"

    def set(self, phy, block, entries):
        status, body = request(self.base(phy, block) + "/set_filter.cmd",
                               {"json": json.dumps({"filter": {m: v for m, (_, v) in entries.items()}})})
        if status != 200:
            fail(f"{self.fid} set {phy}/{block}: {status} {body[:80]!r}")
            return False
        # An empty set creates nothing; a '*' alone creates the phy's address map
        if entries:
            self.model.setdefault((phy, block), {}).update({shown: v for _, (shown, v) in entries.items()
                                                            if shown != WIDE})
            if WIDE in entries:
                self.wide[(phy, block)] = int(entries[WIDE][1])
        return True

    def remove(self, phy, block, macs):
        status, body = request(self.base(phy, block) + "/remove_filter.cmd", {"json": json.dumps({"filter": macs})})
        if status != 200:
            fail(f"{self.fid} remove {phy}/{block}: {status} {body[:80]!r}")
            return False
        for m in macs:
            if m == WIDE:
                self.wide.pop((phy, block), None)
            else:
                self.model.get((phy, block), {}).pop(m, None)
        return True

    def refused(self, label, phy, block, cmd, flt):
        # A request with a bad entry: a 400, and the model stays as it is
        status, body = request(self.base(phy, block) + f"/{cmd}.cmd", {"json": json.dumps({"filter": flt})})
        if status != 400:
            fail(f"{label} {self.fid} {cmd} {phy}/{block}: wanted 400, got {status} {body[:80]!r}")
        elif b"kq7" in body:
            fail(f"{label} {self.fid} {cmd}: the reply echoes the request")

    def maps(self, doc, sep):
        # The filter maps in a read-back, keyed as the model; sep is the field name separator
        def f(name):
            return name.replace(".", sep)
        out = {}
        if self.kind == "class":
            by_phy = doc[f("kismet.classfilter.macaddr.address_by_phy")]
            for phy, m in by_phy.items():
                out[(phy, None)] = m
        else:
            by_phy = doc[f("kismet.packetfilter.macaddr.blocks_by_phy")]
            for phy, blocks in by_phy.items():
                for b in BLOCKS:
                    out[(phy, b)] = blocks[f("kismet.packetfilter.macaddr." + b)]
        return out

    def wide_maps(self, doc, sep):
        # The phy-wide entries in a read-back, keyed as self.wide
        def f(name):
            return name.replace(".", sep)
        if self.kind == "class":
            return {(phy, None): v for phy, v in doc[f("kismet.classfilter.macaddr.phy_wide")].items()}
        out = {}
        for phy, blocks in doc[f("kismet.packetfilter.macaddr.phy_wide")].items():
            if not blocks:
                raise ValueError(f"empty phy-wide block map for {phy}")
            for b, v in blocks.items():
                if b not in BLOCKS:
                    raise ValueError(f"unknown phy-wide block {b}")
                out[(phy, b)] = v
        return out

    def expected(self):
        exp = {k: {m: int(v) for m, v in e.items()} for k, e in self.model.items()}
        if self.kind == "packet":
            # Setting one block creates them all for that phy
            for phy in {p for p, _ in self.model}:
                for b in BLOCKS:
                    exp.setdefault((phy, b), {})
        return exp

    def check(self, label, serializers=SERIALIZERS):
        for ser in serializers:
            status, body = request(f"/filters/{self.kind}/{self.fid}/filter.{ser}")
            if status != 200:
                fail(f"{label} {self.fid}.{ser}: status {status}")
                continue
            try:
                doc = strict(body)
                ordered = strict_ordered(body)
            except (ValueError, UnicodeDecodeError) as e:
                fail(f"{label} {self.fid}.{ser}: does not parse: {e}")
                continue
            if ser == "prettyjson":
                doc = {k: v for k, v in doc.items() if not k.startswith("description.")}
            sep = "_" if ser in ("ekjson", "tjson") else "."
            try:
                got = self.maps(doc, sep)
                got_wide = self.wide_maps(doc, sep)
            except (KeyError, AttributeError, TypeError, ValueError) as e:
                fail(f"{label} {self.fid}.{ser}: layout: {e!r}")
                continue
            if got != self.expected():
                fail(f"{label} {self.fid}.{ser}: entries differ: got {got} want {self.expected()}")
            if got_wide != self.wide:
                fail(f"{label} {self.fid}.{ser}: phy-wide entries differ: got {got_wide} want {self.wide}")
            for keys in mac_key_lists(ordered):
                if keys != sorted(keys):
                    fail(f"{label} {self.fid}.{ser}: filter keys out of order: {keys}")


def mac_key_lists(node):
    # Key lists of every object whose keys are all MACs
    if isinstance(node, list) and all(isinstance(p, tuple) and len(p) == 2 for p in node):
        keys = [k for k, _ in node]
        if keys and all(len(k) == 17 and k.count(":") == 5 for k in keys):
            yield keys
        for _, v in node:
            yield from mac_key_lists(v)
    elif isinstance(node, list):
        for v in node:
            yield from mac_key_lists(v)


def mac(a, b, c):
    return f"02:00:00:{a:02X}:{b:02X}:{c:02X}"


def sequence(targets):
    # A few changes, each read back, as in the requests that crashed the server
    for t in targets:
        t.check("empty")
    for r in range(6):
        for ti, t in enumerate(targets):
            for pi, phy in enumerate(PHYS):
                for block in t.blocks:
                    bi = t.blocks.index(block)
                    entries = {mac(ti, pi * 16 + bi, r * 8 + i): (mac(ti, pi * 16 + bi, r * 8 + i), (i + r) % 2 == 0)
                               for i in range(5)}
                    if r == 0:
                        entries[MASKED[0]] = (MASKED[1], True)
                    t.set(phy, block, entries)
                    if r > 0:
                        t.remove(phy, block, [mac(ti, pi * 16 + bi, (r - 1) * 8 + i) for i in (1, 3)])
            t.check(f"round {r}")


def mixed(targets):
    # One bad entry in a set or remove list changes nothing; JSON objects iterate in sorted key
    # order, so the good entries come first and an apply-as-you-go loop would keep them
    for t in targets:
        block = t.blocks[0]
        t.set("IEEE802.11", block, {"02:00:00:00:4e:13": ("02:00:00:00:4E:13", True)})
        # '*' separates a mask the same as '/'; the read-back key is the address, as for '/'
        t.set("IEEE802.11", block, {MASKED_STAR[0]: (MASKED_STAR[1], True)})
        t.refused("mixed bad MAC", "IEEE802.11", block, "set_filter", {"02:00:00:00:4e:10": True, "kq7mac": True})
        t.refused("mixed bad value", "IEEE802.11", block, "set_filter",
                  {"02:00:00:00:4e:11": True, "02:00:00:00:4e:12": "kq7val"})
        t.refused("mixed bad value on a new phy", "kq7newphy", block, "set_filter",
                  {"02:00:00:00:4e:11": True, "02:00:00:00:4e:12": 1})
        t.refused("mixed remove, bad MAC", "IEEE802.11", block, "remove_filter", ["02:00:00:00:4e:13", "kq7mac"])
        t.refused("mixed remove, not a string", "IEEE802.11", block, "remove_filter", ["02:00:00:00:4e:13", 5])
        # Neither creates a phy: an empty set, and a remove on a phy never set
        t.set("kq7emptyphy", block, {})
        t.remove("kq7neverphy", block, ["02:00:00:00:4e:15"])
        t.check("after mixed lists")


def phy_wide(targets):
    # '*' over REST: set, changed, alongside an address, on a registered phy and on one that
    # isn't, removed (twice); other '*' forms are refused
    for t in targets:
        block = t.blocks[-1]
        t.set("testphy", block, {WIDE: (WIDE, True)})
        t.check("phy-wide set")
        t.set("testphy", block, {WIDE: (WIDE, False), "02:00:00:00:4f:01": ("02:00:00:00:4F:01", True)})
        t.check("phy-wide changed, with an address")
        for bad in ("**", "*FF", " *", "* "):
            t.refused(f"phy-wide bad '{bad}'", "testphy", block, "set_filter", {WIDE: True, bad: True})
        t.refused("phy-wide remove bad", "testphy", block, "remove_filter", [WIDE, "**"])
        t.set("IEEE802.11", block, {WIDE: (WIDE, True)})
        t.check("phy-wide on a registered phy")
        t.remove("IEEE802.11", block, [WIDE])
        t.remove("IEEE802.11", block, [WIDE])
        t.check("phy-wide removed", ["json", "ekjson"])


def filter_default(t):
    status, body = request(f"/filters/{t.kind}/{t.fid}/filter.json")
    if status != 200:
        return None
    return strict(body).get(f"kismet.{t.kind}filter.default")


def set_default(t, value):
    return request(f"/filters/{t.kind}/{t.fid}/set_default.cmd", {"json": json.dumps({"default": value})})


def defaults_refused(targets):
    # An unknown or non-string default is a 400 that changes nothing; known words still work
    for t in targets:
        for start, want in (("block", 1), ("pass", 0)):
            s, _ = set_default(t, start)
            if s != 200 or filter_default(t) != want:
                fail(f"{t.fid}: set_default {start}")
            for bad in ("kq7bogus", "", "blocked", 5, None, True):
                s, body = set_default(t, bad)
                if s != 400:
                    fail(f"{t.fid}: set_default {bad!r} answered {s}, wanted 400")
                elif b"kq7" in body:
                    fail(f"{t.fid}: set_default reply echoes the request")
                if filter_default(t) != want:
                    fail(f"{t.fid}: set_default {bad!r} changed the default")
        for word, want in (("Deny", 1), ("allow", 0), ("1", 1), ("PASS", 0)):
            s, _ = set_default(t, word)
            if s != 200 or filter_default(t) != want:
                fail(f"{t.fid}: set_default {word}")


def kismetdb_star_counts():
    # Logged packets per source among the second replay's stations; None while there's no log
    logs = glob.glob(os.path.join(LOGDIR, "*.kismet"))
    if len(logs) != 1:
        return None
    path = "file:" + urllib.parse.quote(logs[0]) + "?mode=ro"
    try:
        db = sqlite3.connect(path, uri=True, timeout=5)
        try:
            rows = db.execute("SELECT sourcemac, count(*) FROM packets WHERE sourcemac LIKE '02:00:00:5B:01:%' "
                              "GROUP BY sourcemac").fetchall()
        finally:
            db.close()
    except sqlite3.Error as e:
        print(f"kismetdb read: {e}")
        return None
    return {m.upper(): n for m, n in rows}


def star_replay(targets):
    # '*' blocks the phy's sources in the kismetdb packet filter and one station is passed:
    # the log gets that station's packets and no other's
    t = next(t for t in targets if t.fid == "kismetdb_packets")
    # Replayed even when the set fails, so the log shows what got through
    if t.set("IEEE802.11", "source", {WIDE: (WIDE, True), STAR_PASSED: (STAR_PASSED, False)}):
        t.check("star replay set", ["json"])

    uuid = add_source(STAR_PCAP, "false", "filterstar")
    if uuid is None:
        return
    last, steady = None, 0
    for _ in range(120):
        n = source_packets(uuid)
        steady = steady + 1 if n is not None and n == last else 0
        last = n
        if n == STAR_FRAMES or (n and steady >= 8):
            break
        time.sleep(0.25)
    if not last:
        fail("the star replay source received no packets")
        return

    # The log commits every second
    counts, steady = None, 0
    for _ in range(60):
        time.sleep(1)
        now = kismetdb_star_counts()
        steady = steady + 1 if now is not None and now == counts else 0
        counts = now
        if counts and steady >= 3:
            break
    if counts is None:
        fail("no kismetdb log to read")
        return
    others = {m: n for m, n in counts.items() if m != STAR_PASSED}
    print(f"star replay: the source received {last} packets; logged {counts.get(STAR_PASSED, 0)} from the "
          f"passed station, {sum(others.values())} from the others")
    if not counts.get(STAR_PASSED):
        fail("star replay: nothing logged from the passed station")
    if others:
        fail(f"star replay: logged packets from blocked stations: {others}")


def add_source(pcap=PCAP, realtime="true", name="filterflow"):
    # pcapfile doesn't loop, so the flow source is added now and replays for longer than the phase
    status, body = request("/datasource/add_source.cmd",
                           {"json": json.dumps({"definition": f"{pcap}:type=pcapfile,realtime={realtime},name={name}"})},
                           timeout=60)
    if status != 200:
        fail(f"add_source: {status} {body[:120]!r}")
        return None
    return strict(body).get("kismet.datasource.uuid")


def source_packets(uuid):
    status, body = request(f"/datasource/by-uuid/{uuid}/source.json")
    if status != 200:
        return None
    return strict(body).get("kismet.datasource.num_packets")


def concurrent(targets, secs=4.0):
    # Writers use their own MAC ranges and remove what they set, so the end state is the same.
    # A toggler flips the packet filter defaults and puts them back; the readers only parse, so
    # the default they see doesn't matter.
    uuid = add_source()
    before = None
    if uuid is not None:
        for _ in range(120):
            before = source_packets(uuid)
            if before:
                break
            time.sleep(0.25)
        if not before:
            fail("the flow source sent no packets")

    stop = time.monotonic() + secs
    errors = []
    toggles = [0]

    def toggler(fids):
        on = False
        while time.monotonic() < stop:
            on = not on
            for fid in fids:
                s, _ = request(f"/filters/packet/{fid}/set_default.cmd",
                               {"json": json.dumps({"default": "block" if on else "pass"})})
                if s != 200:
                    errors.append(f"toggler {fid}: {s}")
                    return
            toggles[0] += 1

    def writer(t, wi):
        n = 0
        while time.monotonic() < stop:
            macs = [mac(0x80 + wi, n % 256, i) for i in range(4)]
            for block in t.blocks:
                p = t.base("IEEE802.11", block)
                s1, _ = request(p + "/set_filter.cmd", {"json": json.dumps({"filter": {m: True for m in macs}})})
                s2, _ = request(p + "/remove_filter.cmd", {"json": json.dumps({"filter": macs})})
                if s1 != 200 or s2 != 200:
                    errors.append(f"writer {t.fid}: {s1} {s2}")
                    return
            n += 1

    def reader(t):
        while time.monotonic() < stop:
            status, body = request(f"/filters/{t.kind}/{t.fid}/filter.json")
            try:
                if status != 200:
                    raise ValueError(f"status {status}")
                strict(body)
            except (ValueError, UnicodeDecodeError) as e:
                errors.append(f"reader {t.fid}: {e}")
                return

    packet_fids = [t.fid for t in targets if t.kind == "packet"]
    threads = [threading.Thread(target=toggler, args=(packet_fids,))]
    for i, t in enumerate(targets):
        threads.append(threading.Thread(target=writer, args=(t, i)))
        threads.append(threading.Thread(target=reader, args=(t,)))
        threads.append(threading.Thread(target=reader, args=(t,)))
    for th in threads:
        th.start()
    for th in threads:
        th.join()
    for e in errors[:10]:
        fail(f"concurrent {e}")

    if uuid is not None and before:
        # The packets the source received; the filters' verdicts aren't checked here
        after = source_packets(uuid)
        if after is None or after <= before:
            fail(f"the source received no packets during the concurrent phase ({before} -> {after})")
        else:
            print(f"concurrent: the source received {after - before} packets, {toggles[0]} default toggles")
    if toggles[0] == 0:
        fail("the default never toggled")

    for t in targets:
        if t.kind != "packet":
            continue
        s, _ = set_default(t, "pass")
        if s != 200 or filter_default(t) != 0:
            fail(f"{t.fid}: default not restored")
    for t in targets:
        t.check("after concurrent", ["json"])


def main():
    status, _ = request("/session/set_password", {"username": USER, "password": PASSWORD})
    if status != 200:
        fail(f"set_password: {status}")
        return 1
    targets = [
        target("class", "kismetdb_devices", [None]),
        target("packet", "kismetdb_packets", BLOCKS),
        target("packet", "dot11_content", ["source", "network", "any"]),
    ]
    sequence(targets)
    mixed(targets)
    phy_wide(targets)
    defaults_refused(targets)
    concurrent(targets)
    star_replay(targets)
    print(f"checks done, {failures} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, urllib.error.URLError) as e:
        # A refused or reset connection: the server went away
        print(f"FAIL request error: {e!r}")
        sys.exit(1)
