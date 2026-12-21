# Test pcaps for ITS-G5 stations (its_run.sh): GeoNetworking CAM and DENM packets in 802.11 OCB
# frames, plain and in a signed 1609.2 envelope, over radiotap at 5900 MHz and as raw 802.11 with
# an FCS (DLT 105); a station relaying another's packet; and OCB frames claiming an AP's and a
# client's addresses, after them ("forged") or before them ("forgefirst").
# Usage: its_pcaps.py its|forged|forgefirst <outdir>
# Writes <scenario>-0.pcap and <scenario>-fcs-0.pcap (read at full speed) and <scenario>-1.pcap
# (read throttled, so it follows every frame of the first ones).
# Locally administered MACs, open-ocean positions and made-up values only.
import os, struct, sys, zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gen_its as g

def mac(s): return bytes.fromhex(s.replace(":", ""))
BC = g.BC
A = mac("02:00:00:00:4b:01")     # unsecured CAMs, then other OCB frames
B = mac("02:00:00:00:4b:02")     # signed CAMs, heading out of range
C = mac("02:00:00:00:4b:03")     # roadside unit, DENMs, raw 802.11 with FCS
R = mac("02:00:00:00:4b:04")     # its own CAMs, then relays O's packets
O = mac("02:00:00:00:4b:05")     # originator of relayed packets; never transmits
R2 = mac("02:00:00:00:4b:06")    # relays only
AP = mac("02:00:00:00:4b:21")
CL = mac("06:00:00:00:4b:22")
T0 = 1_790_000_000

OCB_MHZ = 5900
AP_MHZ = 5180

def deg(v): return int(round(v * 10_000_000))

# Positions (degrees) and SO PV values each station sends
POS = {
    A: dict(lat=deg(-30.0), lon=deg(-140.0), speed=1389, heading=900, station_type=5),
    B: dict(lat=deg(-31.0), lon=deg(-141.0), speed=-500, heading=3601, station_type=5),
    C: dict(lat=deg(-32.0), lon=deg(-142.0), speed=0, heading=0, station_type=15),
    R: dict(lat=deg(-33.0), lon=deg(-143.0), speed=2000, heading=1800, station_type=6),
    O: dict(lat=deg(-35.0), lon=deg(-150.0), speed=100, heading=100, station_type=5),
    AP: dict(lat=deg(-40.0), lon=deg(-160.0), speed=0, heading=0, station_type=15),
    CL: dict(lat=deg(-41.0), lon=deg(-161.0), speed=0, heading=0, station_type=5),
}

def radiotap(mhz, dbm):
    flags = 0x0140 | (0x4000 if mhz >= 5850 else 0)
    return struct.pack("<BBHI", 0, 0, 13, (1 << 3) | (1 << 5)) + struct.pack("<HHb", mhz, flags, dbm)

def hdr(fc0, fc1, a1, a2, a3, seq):
    return struct.pack("<BBH", fc0, fc1, 0) + a1 + a2 + a3 + struct.pack("<H", (seq & 0xfff) << 4)

def ocb(tx, llc, seq):
    return hdr(0x88, 0x00, BC, tx, BC, seq) + b"\x00\x00" + llc

def gn(tx, origin=None, port=2001, sec=None, ht=5, hst=0, rhl=1, mhl=1, **kw):
    so = g.pv(origin or tx, **dict(POS[origin or tx], **kw))
    v = g.build("x", ht=ht, hst=hst, tx=tx, so=so, rhl=rhl, mhl=mhl, ports=(port, 0), sec=sec)
    return bytes.fromhex(v["llc"])

WSMP = b"\xaa\xaa\x03\x00\x00\x00\x88\xdc" + b"\x03\x00\x80\x20" + bytes(16)

SSID = b"its-test-ap"
def beacon(src, seq):
    return (hdr(0x80, 0x00, BC, src, src, seq) + struct.pack("<QHH", 50_000 + seq * 102_400, 100, 0x0001) +
            b"\x00" + bytes([len(SSID)]) + SSID + b"\x01\x08\x8c\x12\x98\x24\xb0\x48\x60\x6c")

def to_ds(src, bssid, seq):
    return hdr(0x08, 0x01, bssid, src, bssid, seq) + b"\xaa\xaa\x03\x00\x00\x00\x08\x00" + bytes(28)

def build(name):
    """Returns {suffix: (dlt, [(t_us, mhz, dbm, frame)])}"""
    if name == "its":
        f = []
        for i in range(10):
            t = 1_000_000 + i * 100_000
            f.append((t, OCB_MHZ, -55, ocb(A, gn(A), i)))
            f.append((t + 10_000, OCB_MHZ, -60, ocb(B, gn(B, sec="signed"), i)))
            f.append((t + 20_000, OCB_MHZ, -65, ocb(R, gn(R), i)))
            # R and R2 relay O's GeoBroadcast (two hops left of three)
            f.append((t + 30_000, OCB_MHZ, -65, ocb(R, gn(R, origin=O, port=2002, ht=4, mhl=3), 100 + i)))
            f.append((t + 40_000, OCB_MHZ, -70, ocb(R2, gn(R2, origin=O, port=2002, ht=4, mhl=3), i)))
        # C: raw 802.11 with an FCS; DENMs from a roadside unit, heading north
        fcs = []
        for i in range(5):
            fr = ocb(C, gn(C, port=2002), i)
            fcs.append((1_000_000 + i * 100_000, 0, 0, fr + struct.pack("<I", zlib.crc32(fr) & 0xffffffff)))
        # Later: A sends WSMP and an encrypted packet, then a CAM stamped before all the others
        # with another station type; R sends a CAM with an out-of-range position
        later = []
        for i in range(3):
            later.append((2_000_000 + i * 100_000, OCB_MHZ, -55, ocb(A, WSMP, 50 + i)))
        enc = bytearray(gn(A, sec="signed"))
        enc[8 + 5] = 0x82
        later.append((2_500_000, OCB_MHZ, -55, ocb(A, bytes(enc), 60)))
        later.append((0, OCB_MHZ, -55, ocb(A, gn(A, station_type=8, lat=deg(-20.0)), 61)))
        later.append((2_600_000, OCB_MHZ, -65, ocb(R, gn(R, lat=900000001), 62)))
        return {"0": (127, f), "fcs-0": (105, fcs), "1": (127, later)}
    if name == "forged":
        # The AP and its client; then CAMs claiming their addresses (A2 and MID), louder, and a
        # real station
        infra = []
        for i in range(20):
            infra.append((i * 102_400, AP_MHZ, -60, beacon(AP, i)))
            infra.append((i * 102_400 + 10_000, AP_MHZ, -50, to_ds(CL, AP, 200 + i)))
        forged = []
        for i in range(5):
            t = i * 100_000
            forged.append((t, OCB_MHZ, -30, ocb(AP, gn(AP), 300 + i)))
            forged.append((t + 10_000, OCB_MHZ, -30, ocb(CL, gn(CL), 400 + i)))
            forged.append((t + 20_000, OCB_MHZ, -55, ocb(A, gn(A), i)))
        return {"0": (127, infra), "1": (127, forged)}
    if name == "forgefirst":
        # The same CAMs before the AP and its client are seen: the AP's beacons and the
        # client's to-DS data come after them
        forged = []
        for i in range(5):
            t = i * 100_000
            forged.append((t, OCB_MHZ, -30, ocb(AP, gn(AP), 300 + i)))
            forged.append((t + 10_000, OCB_MHZ, -30, ocb(CL, gn(CL), 400 + i)))
            forged.append((t + 20_000, OCB_MHZ, -55, ocb(A, gn(A), i)))
        infra = []
        for i in range(20):
            infra.append((1_000_000 + i * 102_400, AP_MHZ, -60, beacon(AP, i)))
            infra.append((1_000_000 + i * 102_400 + 10_000, AP_MHZ, -50, to_ds(CL, AP, 200 + i)))
        return {"0": (127, forged), "1": (127, infra)}
    raise SystemExit("unknown scenario " + name)

name, outdir = sys.argv[1], sys.argv[2]
for suffix, (dlt, frames) in build(name).items():
    frames = sorted(frames, key=lambda x: x[0])
    with open("%s/%s-%s.pcap" % (outdir, name, suffix), "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, dlt))
        for t, mhz, dbm, p in frames:
            if dlt == 127:
                p = radiotap(mhz, dbm) + p
            f.write(struct.pack("<IIII", T0 + t // 1_000_000, t % 1_000_000, len(p), len(p)) + p)
    print("%s-%s: %d frames" % (name, suffix, len(frames)))
