# Drives one hazard_run.sh scenario against a running Kismet and checks it: subscribes to the
# DOT11_ITS_HAZARD event on the event bus websocket, adds the scenario's pcap as a source, waits
# for it to be read (and for the 1 s timer to publish), then checks the events, the active
# warnings at /phy/phy80211/its/hazards.json, the status counters, the stations' newest DENM and
# the alerts.  Every REST reply and websocket message is parsed strictly.
# Usage: hazard_check.py <scenario> <port> <workdir> <pcap> <kismet log>
import base64, json, os, socket, struct, sys, time, urllib.error, urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import hazard_pcaps as hp

AUTH = base64.b64encode(b"itstest:itstest").decode()
EVENT = "DOT11_ITS_HAZARD"

def macstr(m):
    return ":".join("%02X" % b for b in m)

def strict_json(raw):
    def bad_const(c): raise ValueError("non-JSON constant " + c)
    return json.loads(raw.decode("utf-8", "strict"), parse_constant=bad_const)

def req(port, path, body=None):
    r = urllib.request.Request("http://127.0.0.1:%s%s" % (port, path),
            data=None if body is None else json.dumps(body).encode(),
            headers={"Authorization": "Basic " + AUTH, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(r, timeout=30) as f:
            return f.status, f.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()

class Events:
    def __init__(self, port):
        self.s = socket.create_connection(("127.0.0.1", int(port)), timeout=10)
        key = base64.b64encode(os.urandom(16)).decode()
        self.s.sendall(("GET /eventbus/events.ws HTTP/1.1\r\nHost: 127.0.0.1:%s\r\nUpgrade: websocket\r\n"
                "Connection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n"
                "Authorization: Basic %s\r\n\r\n" % (port, key, AUTH)).encode())
        buf = b""
        while b"\r\n\r\n" not in buf:
            c = self.s.recv(4096)
            if not c:
                raise SystemExit("eventbus: closed during the handshake")
            buf += c
        head, self.buf = buf.split(b"\r\n\r\n", 1)
        if b" 101 " not in head.split(b"\r\n")[0]:
            raise SystemExit("eventbus: handshake %r" % head.split(b"\r\n")[0])
        self.msg = b""
        self.got = []
        p = json.dumps({"SUBSCRIBE": EVENT}).encode()
        m = os.urandom(4)
        self.s.sendall(bytes([0x81, 0x80 | len(p)]) + m + bytes(b ^ m[i % 4] for i, b in enumerate(p)))

    def poll(self, secs):
        self.s.settimeout(0.2)
        end = time.time() + secs
        while time.time() < end:
            try:
                c = self.s.recv(65536)
                if not c:
                    return
                self.buf += c
            except socket.timeout:
                pass
            while len(self.buf) >= 2:
                b = self.buf
                n, off = b[1] & 0x7f, 2
                if n == 126:
                    if len(b) < 4:
                        break
                    n, off = struct.unpack(">H", b[2:4])[0], 4
                elif n == 127:
                    if len(b) < 10:
                        break
                    n, off = struct.unpack(">Q", b[2:10])[0], 10
                if len(b) < off + n:
                    break
                fin, op, payload = b[0] & 0x80, b[0] & 0x0f, b[off:off + n]
                self.buf = b[off + n:]
                if op in (0, 1):
                    self.msg += payload
                    if fin:
                        self.got.append(strict_json(self.msg))
                        self.msg = b""

def wait_read(ev, log, secs=60):
    end = time.time() + secs
    while time.time() < end:
        ev.poll(0.5)
        with open(log, "rb") as f:
            if b"end of pcapfile reached" in f.read():
                return True
    return False

def run(scenario, port, d, pcap, log):
    ev = Events(port)
    ev.poll(0.5)
    # Read in order: frames of different stations go to different packet threads, so at full
    # speed a negation can be handled before the warning it ends (then the warning is ignored,
    # which the unit tests cover).  The flood is read at full speed on purpose.
    opt = "realtime=false" if scenario in ("hz_flood", "hz_cap") else "pps=20"
    code, raw = req(port, "/datasource/add_source.cmd", {"definition": pcap + ":type=pcapfile," + opt})
    if code != 200:
        raise SystemExit("add_source: %d %r" % (code, raw[:200]))
    if not wait_read(ev, log):
        raise SystemExit("the pcap was not read")
    # Published by the 1 s timer; the last warnings of hz_expire and hz_ahead run out 4 and 2 s
    # after the replay
    ev.poll(8 if scenario in ("hz_expire", "hz_ahead") else 2.5)

    out = {"events": ev.got}
    for name, path, body in [
            ("hazards", "/phy/phy80211/its/hazards.json", None),
            ("status", "/phy/phy80211/its/status.json", None),
            ("alerts", "/alerts/all_alerts.json", None),
            ("devices", "/devices/views/all/devices.json",
                {"fields": ["kismet.device.base.macaddr", "kismet.device.base.key",
                    "its.device/its.device.last_denm/its.denm.validity_duration"]}),
            ("fields", "/phy/phy80211/its/hazards.json",
                {"fields": ["its.hazard.state", "its.hazard.station_key"]})]:
        code, raw = req(port, path, body)
        if code != 200:
            raise SystemExit("%s: HTTP %d" % (path, code))
        out[name] = strict_json(raw)
    with open(d + "/probe.json", "w") as f:
        json.dump(out, f)
    return out

def summary(events):
    return [(e["its.hazard.event"], e[EVENT]["its.hazard.state"], e[EVENT]["its.hazard.action_station_id"],
            e[EVENT]["its.hazard.action_sequence"]) for e in events]

def check(scenario, out):
    errors = []
    events = out["events"]
    ev = summary(events)
    hz = out["hazards"]
    st = out["status"]
    devs = {dv["kismet.device.base.macaddr"].upper(): dv for dv in out["devices"]}
    ids = hp.p.IDS

    def counters(**want):
        for k, v in want.items():
            if st.get("dot11.its." + k) != v:
                errors.append("status %s %r, want %r" % (k, st.get("dot11.its." + k), v))

    def events_are(want):
        if ev != want:
            errors.append("events %r, want %r" % (ev, want))

    def validity(m, want):
        got = devs.get(macstr(m), {}).get("its.denm.validity_duration")
        if got != want:
            errors.append("%s last_denm validity %r, want %r" % (macstr(m), got, want))

    def one_active(orig, seq, mac):
        if len(hz) != 1:
            errors.append("%d active warnings, want 1" % len(hz))
            return None
        h = hz[0]
        if (h["its.hazard.action_station_id"], h["its.hazard.action_sequence"], h["its.hazard.state"]) != \
                (orig, seq, "active"):
            errors.append("active warning %r" % h)
        if h["its.hazard.station_mac"].upper() != macstr(mac):
            errors.append("warning station %s, want %s" % (h["its.hazard.station_mac"], macstr(mac)))
        if h["its.hazard.station_key"] != devs.get(macstr(mac), {}).get("kismet.device.base.key"):
            errors.append("warning station key doesn't name the station's device")
        return h

    # Every event's record is a whole its.hazard record, and the end reason is its state
    for e in events:
        r = e.get(EVENT, {})
        if len([k for k in r if k.startswith("its.hazard.")]) != 23:
            errors.append("event record fields: %r" % sorted(r))
    for h in hz:
        if h["its.hazard.state"] != "active":
            errors.append("hazards.json serves a %s warning" % h["its.hazard.state"])
    if len(out["fields"]) != len(hz) or any(sorted(f) != ["its.hazard.state", "its.hazard.station_key"]
            for f in out["fields"]):
        errors.append("field simplification of hazards.json: %r" % out["fields"][:2])

    s1, s2, s3, o = ids[hp.S1], ids[hp.S2], ids[hp.S3], ids[hp.O]
    t0 = hp.p.T0

    if scenario == "hz_life":
        events_are([("new", "active", s1, 1), ("changed", "active", s1, 1), ("new", "active", s1, 2),
            ("ended", "cancelled", s1, 1)])
        h = one_active(s1, 2, hp.S1)
        if h and (h["its.hazard.cause"], h["its.hazard.subcause"], h["its.hazard.validity_duration"],
                h["its.hazard.first_time"], h["its.hazard.end_time"]) != (3, 1, 120, t0 + 6, t0 + 126):
            errors.append("warning values %r" % h)
        if h and (abs(h["its.hazard.station_lat"] - -45.0) > 1e-6 or abs(h["its.hazard.event_lat"] - -45.2) > 1e-6):
            errors.append("warning positions %r %r" % (h["its.hazard.station_lat"], h["its.hazard.event_lat"]))
        ended = events[3][EVENT]
        if (ended["its.hazard.terminated_by"].upper(), ended["its.hazard.end_time"], ended["its.hazard.revision"],
                ended["its.hazard.cause"]) != (macstr(hp.S1), t0 + 10, 1, 9):
            errors.append("cancelled record %r" % ended)
        moved = events[1][EVENT]
        if moved["its.hazard.revision"] != 1:
            errors.append("changed record revision %r" % moved["its.hazard.revision"])
        validity(hp.S1, 300)
        counters(hazards_max=1024, hazards_active=1, hazards_unmatched=1, hazards_stale=0, hazards_future=0,
                hazards_older=0, hazard_events_dropped=0)
    elif scenario == "hz_expire":
        events_are([("new", "active", s1, 1), ("ended", "expired", s1, 1), ("new", "active", s1, 2),
            ("ended", "expired", s1, 2)])
        if len(events) == 4 and events[1][EVENT]["its.hazard.end_time"] != t0 + 5:
            errors.append("expired at %r" % events[1][EVENT]["its.hazard.end_time"])
        if hz:
            errors.append("%d active warnings, want 0" % len(hz))
        counters(hazards_active=0, hazards_stale=0)
    elif scenario == "hz_negate":
        events_are([("new", "active", s1, 1), ("ended", "negated", s1, 1)])
        if len(events) == 2 and events[1][EVENT]["its.hazard.terminated_by"].upper() != macstr(hp.S2):
            errors.append("negated by %r" % events[1][EVENT]["its.hazard.terminated_by"])
        if len(events) == 2 and events[1][EVENT]["its.hazard.station_mac"].upper() != macstr(hp.S1):
            errors.append("negated warning's station %r" % events[1][EVENT]["its.hazard.station_mac"])
        if hz:
            errors.append("%d active warnings, want 0" % len(hz))
        counters(hazards_active=0, hazards_unmatched=1)
    elif scenario == "hz_relayed":
        events_are([("new", "active", o, 5)])
        one_active(o, 5, hp.S3)
        counters(hazards_active=1)
    elif scenario == "hz_replay":
        events_are([("new", "active", s1, 3), ("changed", "active", s1, 3)])
        h = one_active(s1, 3, hp.S1)
        if h and h["its.hazard.cause"] != 9:
            errors.append("cause %r after an older update" % h["its.hazard.cause"])
        counters(hazards_stale=1, hazards_future=1, hazards_older=1)
    elif scenario == "hz_over":
        events_are([("new", "active", s1, 1), ("ended", "expired", s1, 1)])
        if len(events) == 2 and (events[1][EVENT]["its.hazard.end_time"],
                events[1][EVENT]["its.hazard.validity_duration"]) != (t0 + 4, 2):
            errors.append("ended record %r" % events[1][EVENT])
        if hz:
            errors.append("%d active warnings, want 0" % len(hz))
        counters(hazards_active=0, hazards_stale=0, hazards_older=1)
    elif scenario == "hz_ahead":
        events_are([("new", "active", s1, 1), ("changed", "active", s1, 1), ("new", "active", s2, 2),
            ("ended", "expired", s2, 2)])
        one_active(s1, 1, hp.S1)
        counters(hazards_active=1, hazards_stale=0, hazards_future=0, hazards_older=0)
    elif scenario == "hz_flood":
        # Packet threads interleave the two floods, so the rotating addresses can push out S1's
        # warnings while it's still sending and S1 gets more in, up to all of them (the unit tests
        # cover the refusals); the totals still have to agree
        news = sum(1 for e in ev if e[0] == "new")
        ended = [e for e in ev if e[0] == "ended"]
        refused = st.get("dot11.its.hazards_refused", -1)
        if not 0 <= refused <= 68 or news != 300 - refused or len(ended) != news - 64 or \
                any(e[1] != "evicted" for e in ended):
            errors.append("%d new and %d ended events, %d refused (%r)" % (news, len(ended), refused, ended[:3]))
        if len(hz) != 64:
            errors.append("%d active warnings, want 64" % len(hz))
        per = {}
        for h in hz:
            per[h["its.hazard.station_mac"]] = per.get(h["its.hazard.station_mac"], 0) + 1
        if max(per.values(), default=0) > 32:
            errors.append("a station holds %d warnings" % max(per.values()))
        counters(hazards_max=64, hazards_active=64, hazards_evicted=len(ended), hazard_events_dropped=0)
    elif scenario == "hz_cap":
        # Nothing is evicted, so the station's limit refuses the same number however the packet
        # threads interleave
        if len(ev) != 232 or any(e[0] != "new" for e in ev):
            errors.append("%d events, want 232 new" % len(ev))
        counters(hazards_active=232, hazards_refused=68, hazards_evicted=0, hazard_events_dropped=0)
    elif scenario == "hz_revoke":
        events_are([("new", "active", s1, 1), ("new", "active", s2, 1), ("ended", "revoked", s1, 1)])
        one_active(s2, 1, hp.S2)
        if not any(a.get("kismet.alert.header") == "DOT11OCBSPOOF" for a in out["alerts"]):
            errors.append("no DOT11OCBSPOOF alert")
    elif scenario == "hz_off":
        events_are([])
        if hz:
            errors.append("%d active warnings with tracking off" % len(hz))
        validity(hp.S1, 90)
        counters(hazards_max=0, hazards_active=0)

    return errors

def main():
    scenario, port, d, pcap, log = sys.argv[1:6]
    out = run(scenario, port, d, pcap, log)
    errors = check(scenario, out)
    if errors:
        print("; ".join(errors))
        sys.exit(1)
    print("%d events, %d active" % (len(out["events"]), len(out["hazards"])))

if __name__ == "__main__":
    main()
