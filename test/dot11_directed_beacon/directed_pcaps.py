# Test pcaps for the 802.11 directed beacon alert (DOT11DIRECTEDBEACON): beacon response mode
# with and without an FCS, the benign and corrupt cases that must stay quiet, rate limited
# alerts and a BSSID flood.  Radiotap (DLT 127) with a checked FCS, or DLT 105 without one.
# Usage: directed_pcaps.py <scenario> <outdir>
# Locally administered MACs and generic SSIDs only.
import random, struct, sys, zlib

BC = b"\xff" * 6
RATES = b"\x01\x08\x82\x84\x8b\x96\x0c\x12\x18\x24"
T0 = 1_790_000_000     # capture epoch
MS = 1000

def dev(n, kind=0x02): return bytes([kind, 0, 0, 0, (n >> 8) & 0xff, n & 0xff])
AP = dev(0x4401)
AP2 = dev(0x4402)
AP3 = dev(0x4403)

def clients(n): return [dev(0x1000 + i, 0x06) for i in range(n)]

class Seq:
    n = 0
    @classmethod
    def next(cls):
        cls.n = (cls.n + 1) & 0xfff
        return cls.n

# Frame control flags: 0x08 retry
def hdr(fc, a1, a2, a3, flags=0, seq=None):
    return struct.pack("<BBH", fc, flags, 0) + a1 + a2 + a3 + \
        struct.pack("<H", (Seq.next() if seq is None else seq) << 4)

def ssid_ie(ssid): return b"\x00" + bytes([len(ssid)]) + ssid

def fixed(t): return struct.pack("<QHH", 50_000_000 + t, 100, 0x0411)

def beacon(t, bssid, ssid, dest=BC, chan=6, extra=b"", flags=0, seq=None):
    return (t, hdr(0x80, dest, bssid, bssid, flags, seq) + fixed(t) + ssid_ie(ssid) + RATES +
            b"\x03\x01" + bytes([chan]) + extra)

def probe_req(t, client, ssid):
    return (t, hdr(0x40, BC, client, BC) + ssid_ie(ssid) + RATES)

def beacons(bssid, ssid, start, count, step=102_400, **kw):
    return [beacon(start + i * step, bssid, ssid, **kw) for i in range(count)]

# MBSSID element with nontransmitted profiles (ssid, index), as in a beacon
def mbssid(profiles, n=2):
    body = b""
    for ssid, idx in profiles:
        prof = b"\x53\x02\x11\x04" + ssid_ie(ssid) + b"\x55\x03" + bytes([idx, 1, 0])
        body += b"\x00" + bytes([len(prof)]) + prof
    return b"\x47" + bytes([1 + len(body), n]) + body

def beaconresp(nets, ap=AP, own=b"dbr-own", start=0):
    # beacon response mode: each client probes, the AP answers with a unicast beacon
    cl = clients(len(nets))
    out = beacons(ap, own, start, 30)
    for i, (c, n) in enumerate(zip(cl, nets)):
        t = start + 200 * MS + i * 300 * MS
        out += [probe_req(t, c, n), beacon(t + 3 * MS, ap, n, dest=c)]
    return out

def names(prefix, n): return [b"%s-%02d" % (prefix, i) for i in range(n)]

# Per scenario: frames per file, and the link type; "fcs" frames get a radiotap header with
# an FCS, "badfcs" one with a wrong FCS, "badflag" one with the bad FCS flag set
def build(name):
    cl = clients(8)
    if name == "beaconresp_fcs":
        return "fcs", [beaconresp(names(b"dbr", 4))]
    if name == "beaconresp_nofcs":
        return "raw", [beaconresp(names(b"dbr", 4))]
    if name == "same_ssid":
        # only ever the SSID it broadcasts too: not karma, still directed
        return "fcs", [beaconresp([b"dbr-own"] * 4)]
    if name in ("single", "single_min1"):
        return "fcs", [beacons(AP, b"dbr-own", 0, 30) + [beacon(500 * MS, AP, b"dbr-own", dest=cl[0])]]
    if name == "single_retry":
        # one directed beacon and its retransmission (same sequence number, retry bit)
        f = [beacon(500 * MS, AP, b"dbr-own", dest=cl[0], seq=0x123),
             beacon(502 * MS, AP, b"dbr-own", dest=cl[0], seq=0x123, flags=0x08)]
        return "fcs", [beacons(AP, b"dbr-own", 0, 30) + f]
    if name == "badfcs":
        return "badfcs", [beaconresp(names(b"dbr", 4))]
    if name == "badflag":
        return "badflag", [beaconresp(names(b"dbr", 4))]
    if name == "corrupt":
        # broadcast beacons without an FCS, 20 of them with addr1 bits knocked out, the
        # group bit always among them
        rnd = random.Random(186)
        out = []
        for i in range(200):
            dest = BC
            if i % 10 == 5:
                b = bytearray(BC)
                b[0] &= 0xfe
                for _ in range(rnd.randint(0, 6)):
                    bit = rnd.randrange(48)
                    b[bit // 8] &= ~(1 << (bit % 8)) & 0xff
                dest = bytes(b)
            out.append(beacon(i * 102_400, AP, b"dbr-own", dest=dest))
        return "raw", [out]
    if name == "multicast":
        out = beacons(AP, b"dbr-own", 0, 30)
        for i, d in enumerate([bytes.fromhex("01005e0000fb"), bytes.fromhex("333300000001"),
                               bytes.fromhex("0180c2000000"), b"\x00" * 6] * 3):
            out.append(beacon(500 * MS + i * 10 * MS, AP, b"dbr-own", dest=d))
        return "fcs", [out]
    if name == "ignored":
        # AP listed exactly, AP2 by a mask
        return "fcs", [beaconresp(names(b"dbr", 4)) + beaconresp(names(b"dbs", 4), ap=AP2, own=b"dbs-own")]
    if name == "mbssid":
        # an MBSSID transmitter answering with unicast beacons; only the transmitter alerts
        ext = mbssid([(b"dbr-guest", 1), (b"dbr-iot", 2)])
        out = beacons(AP, b"dbr-own", 0, 30, extra=ext)
        for i in range(4):
            t = 200 * MS + i * 300 * MS
            out += [probe_req(t, cl[i], b"dbr-own"), beacon(t + 3 * MS, AP, b"dbr-own", dest=cl[i], extra=ext)]
        return "fcs", [out]
    if name == "dupes":
        # the same single directed beacon heard by two sensors: one frame, not two
        f = beacons(AP, b"dbr-own", 0, 5) + [beacon(600 * MS, AP, b"dbr-own", dest=cl[0], seq=0x456)]
        return "fcs", [f, list(f)]
    if name == "ratelimit":
        # three BSSIDs suspect within one second; the burst limit (1/sec) holds two of the
        # alerts, which later directed beacons raise; the burst count resets 1 to 2 s (whole
        # seconds) after the last alert, so it goes on for 9 s at pps=10
        aps = [AP, AP2, AP3]
        out = []
        for j, ap in enumerate(aps):
            out += beacons(ap, b"dbr-%d" % j, 0, 3)
        t = 400 * MS
        for r in range(30):
            for j, ap in enumerate(aps):
                out.append(beacon(t, ap, b"dbr-%d" % j, dest=cl[j]))
                t += 100 * MS
        return "fcs", [out]
    if name == "flood":
        # 5000 BSSIDs, each sending two directed beacons
        out = []
        for i in range(5000):
            b = dev(0x8000 + i)
            out += [beacon(i * 100, b, b"dbf", dest=cl[i % 8]), beacon(i * 100 + 50, b, b"dbf", dest=cl[i % 8])]
        return "fcs", [out]
    raise SystemExit("unknown scenario " + name)

# Radiotap: version, pad, length 9, present = flags; flags 0x10 FCS at end, 0x40 bad FCS
def radiotap(flags): return struct.pack("<BBHIB", 0, 0, 9, 0x2, flags)

def encap(kind, p):
    fcs = struct.pack("<I", zlib.crc32(p) & 0xffffffff)
    if kind == "raw":
        return p
    if kind == "fcs":
        return radiotap(0x10) + p + fcs
    if kind == "badfcs":
        return radiotap(0x10) + p + struct.pack("<I", (zlib.crc32(p) ^ 0x5a5a5a5a) & 0xffffffff)
    if kind == "badflag":
        return radiotap(0x50) + p + fcs
    raise SystemExit("unknown kind " + kind)

name, outdir = sys.argv[1], sys.argv[2]
kind, files = build(name)
dlt = 105 if kind == "raw" else 127
for n, frames in enumerate(files):
    frames = sorted(frames, key=lambda x: x[0])
    with open("%s/%s-%d.pcap" % (outdir, name, n), "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, dlt))
        for t, p in frames:
            p = encap(kind, p)
            f.write(struct.pack("<IIII", T0 + t // 1_000_000, t % 1_000_000, len(p), len(p)) + p)
    print("%s-%d: %d frames" % (name, n, len(frames)))
