# Sets and removes class and packet filter MACs through the REST API and reads every filter
# back after each change, in each serializer, checking that the server stays up and that the
# output strict-parses to exactly the entries set.  A set or remove with one bad entry must be
# a 400 that changes nothing.  Then sets, removes, toggles the packet filter defaults and reads
# from several threads at once while a pcapfile source replays data frames through the
# filters.  Run by run.sh; synthetic, locally administered MACs only.
#
# Usage: python3 -I check.py URL USER PASSWORD PCAP

import base64
import json
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

URL, USER, PASSWORD, PCAP = sys.argv[1:5]
AUTH = "Basic " + base64.b64encode(f"{USER}:{PASSWORD}".encode()).decode()
PHYS = ["IEEE802.11", "testphy"]
BLOCKS = ["source", "destination", "network", "other", "any"]
SERIALIZERS = ["json", "prettyjson", "ekjson", "itjson", "tjson"]
MASKED = ("06:00:00:00:00:00/FF:FF:FF:00:00:00", "06:00:00:00:00:00")
MASKED_STAR = ("0A:00:00:00:00:00*FF:FF:00:00:00:00", "0A:00:00:00:00:00")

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
        # model[(phy, block)][mac] = value
        self.model = {}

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
        # An empty set creates nothing
        if entries:
            self.model.setdefault((phy, block), {}).update({shown: v for _, (shown, v) in entries.items()})
        return True

    def remove(self, phy, block, macs):
        status, body = request(self.base(phy, block) + "/remove_filter.cmd", {"json": json.dumps({"filter": macs})})
        if status != 200:
            fail(f"{self.fid} remove {phy}/{block}: {status} {body[:80]!r}")
            return False
        for m in macs:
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
            except (KeyError, AttributeError, TypeError) as e:
                fail(f"{label} {self.fid}.{ser}: layout: {e!r}")
                continue
            if got != self.expected():
                fail(f"{label} {self.fid}.{ser}: entries differ: got {got} want {self.expected()}")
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


def packet_default(fid):
    status, body = request(f"/filters/packet/{fid}/filter.json")
    if status != 200:
        return None
    return strict(body).get("kismet.packetfilter.default")


def add_source():
    # pcapfile doesn't loop, so the source is added now and replays for longer than the phase
    status, body = request("/datasource/add_source.cmd",
                           {"json": json.dumps({"definition": f"{PCAP}:type=pcapfile,realtime=true,name=filterflow"})},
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
        after = source_packets(uuid)
        if after is None or after <= before:
            fail(f"no packets through the filters during the concurrent phase ({before} -> {after})")
        else:
            print(f"concurrent: {after - before} packets, {toggles[0]} default toggles")
    if toggles[0] == 0:
        fail("the default never toggled")

    for fid in packet_fids:
        s, _ = request(f"/filters/packet/{fid}/set_default.cmd", {"json": json.dumps({"default": "pass"})})
        if s != 200 or packet_default(fid) != 0:
            fail(f"{fid}: default not restored")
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
    concurrent(targets)
    print(f"checks done, {failures} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, urllib.error.URLError) as e:
        # A refused or reset connection: the server went away
        print(f"FAIL request error: {e!r}")
        sys.exit(1)
