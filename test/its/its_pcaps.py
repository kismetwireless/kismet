# Test pcaps for ITS-G5 stations (its_run.sh): GeoNetworking CAM and DENM packets (UPER bodies
# from gen_uper.py) in 802.11 OCB frames, plain and in a signed 1609.2 envelope, over radiotap at
# 5900 MHz and as raw 802.11 with an FCS (DLT 105); older and undecodable CAMs and DENMs; CAMs
# placed away from their packet's sender position; a station relaying another's packet; a station
# typed only by its own DENMs; OCB frames claiming an AP's and a client's addresses, after them
# ("forged") or before them ("forgefirst"); and stations sending unsigned, signed, encrypted,
# relayed and repeated messages ("unsigned", and "unsignedrate" with a longer throttled part).
# Usage: its_pcaps.py its|forged|forgefirst|unsigned|unsignedrate <outdir>
# Writes <scenario>-0.pcap and <scenario>-fcs-0.pcap (read at full speed) and <scenario>-1.pcap
# (read throttled, so it follows every frame of the first ones).
# Locally administered MACs, open-ocean positions and made-up values only.
import os, struct, sys, zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gen_its as g
import gen_uper as u

def mac(s): return bytes.fromhex(s.replace(":", ""))
BC = g.BC
A = mac("02:00:00:00:4b:01")     # unsecured CAMs, then other OCB frames
B = mac("02:00:00:00:4b:02")     # signed CAMs, heading out of range
C = mac("02:00:00:00:4b:03")     # roadside unit, DENMs, raw 802.11 with FCS
R = mac("02:00:00:00:4b:04")     # its own CAMs, then relays O's packets
O = mac("02:00:00:00:4b:05")     # originator of relayed packets; never transmits
R2 = mac("02:00:00:00:4b:06")    # relays only
D = mac("02:00:00:00:4b:07")     # unknown GN type, DENMs of its own, then one it repeats for O
# E, F and G send other packets in "unsigned"
E = mac("02:00:00:00:4b:08")     # CAMs with 6 bytes added after generationDeltaTime
F = mac("02:00:00:00:4b:09")     # a CAM 900 m from its sender position, then one 1100 m away
G = mac("02:00:00:00:4b:0a")     # E's CAMs, the first before it has a position
H = mac("02:00:00:00:4b:0b")     # E's CAMs, plain ("unsigned")
J = mac("02:00:00:00:4b:0c")     # E's CAMs, signed ("unsigned")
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
    D: dict(lat=deg(-34.0), lon=deg(-144.0), speed=0, heading=0, station_type=0),
    E: dict(lat=deg(-36.0), lon=deg(-145.0), speed=1000, heading=2700, station_type=5),
    F: dict(lat=deg(-37.0), lon=deg(-146.0), speed=1000, heading=2700, station_type=5),
    G: dict(lat=deg(-36.0), lon=deg(-147.0), speed=1000, heading=2700, station_type=5),
    H: dict(lat=deg(-36.0), lon=deg(-148.0), speed=0, heading=0, station_type=5),
    J: dict(lat=deg(-36.0), lon=deg(-149.0), speed=0, heading=0, station_type=5),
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

# ITS station ids (ItsPduHeader) and CAM altitudes (cm; 800001 is unavailable)
IDS = {A: 0xa0000001, B: 0xb0000002, C: 0xc0000003, R: 0xd0000004, O: 0xe0000005, AP: 0xf0000021,
        CL: 0xf0000022, D: 0x90000007, E: 0x80000008, F: 0x80000009, G: 0x8000000a,
        H: 0x8000000b, J: 0x8000000c}
ALT = {A: 12345, B: 800001, C: 0, R: 50000, O: 0, AP: 0, CL: 0, D: 0, E: 1000, F: 2000, G: 1000, H: 1000,
        J: 1000}
# DENM management stationType where it isn't the SO PV's
DENM_ST = {D: 10}

# DENM event position (degrees): not where any station is
EVENT = (-32.5, -142.5)
DETECTION = 0x0123456789

def cam_body(tx, station=None, **kw):
    p = POS[tx]
    pos = u.pos(lat=kw.pop("lat", p["lat"]), lon=p["lon"], altitude=ALT[tx])
    v = u.cam("x", station=station or IDS[tx], st=kw.pop("station_type", p["station_type"]), p=pos,
            heading=min(p["heading"], 3601), speed=abs(p["speed"]), **kw)
    return bytes.fromhex(v["pdu"])

# The shifted CAM still decodes, as a pedestrian near the pole
def shifted_cam_body(tx, counter):
    body = cam_body(tx)
    return body[:8] + b"\x00\x10\x00\x00\x00" + bytes([counter]) + body[8:]

def denm_body(tx, seq=0, cause=2, subcause=3, originator=None):
    pos = u.pos(lat=deg(EVENT[0]), lon=deg(EVENT[1]), altitude=0)
    orig = originator or tx
    v = u.denm("x", station=IDS[tx], action_station=IDS[orig], seq=seq, detection=DETECTION + seq,
            reference=DETECTION + seq + 1, p=pos, st=DENM_ST.get(orig, POS[orig]["station_type"]),
            cause=cause, subcause=subcause, situation=True)
    return bytes.fromhex(v["pdu"])

def gn(tx, origin=None, port=2001, sec=None, ht=5, hst=0, rhl=1, mhl=1, body=None, **kw):
    src = origin or tx
    if body is None:
        body = cam_body(src) if port == 2001 else denm_body(src)
    so = g.pv(src, **dict(POS[src], **kw))
    v = g.build("x", ht=ht, hst=hst, tx=tx, so=so, rhl=rhl, mhl=mhl, ports=(port, 0), sec=sec, body=body)
    return bytes.fromhex(v["llc"])

def encrypted(tx):
    # The envelope's content tag, after LLC/SNAP and the basic header and version
    p = bytearray(gn(tx, sec="signed"))
    p[8 + 5] = 0x82
    return bytes(p)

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
        # D: first a packet on another port whose GN address says roadside unit; then an unknown
        # GN type, and its own DENMs name its type (a vehicle), which a newer one it repeats for O
        # (O's actionId and type) doesn't change
        f.append((1_040_000, OCB_MHZ, -60, ocb(D, gn(D, port=2010, station_type=15, body=bytes(8)), 8)))
        for i in range(3):
            f.append((1_050_000 + i * 100_000, OCB_MHZ, -60, ocb(D, gn(D, port=2002,
                    body=denm_body(D, seq=i)), i)))
        f.append((1_950_000, OCB_MHZ, -60, ocb(D, gn(D, port=2002, body=denm_body(D, seq=3, originator=O)), 3)))
        for i in range(5):
            f.append((1_060_000 + i * 100_000, OCB_MHZ, -60, ocb(E, gn(E, body=shifted_cam_body(E, i)), i)))
        # F: 0.0081 degrees of latitude is 901 m, 0.0099 is 1101 m
        f.append((1_070_000, OCB_MHZ, -60, ocb(F, gn(F, body=cam_body(F, lat=deg(-37.0081))), 0)))
        f.append((1_170_000, OCB_MHZ, -60, ocb(F, gn(F, body=cam_body(F, lat=deg(-37.0099),
                station=0x80000099, station_type=15)), 1)))
        # G: the first shifted CAM can't be checked and types it a pedestrian, until the next one
        f.append((1_080_000, OCB_MHZ, -60, ocb(G, gn(G, lat=0, lon=0, body=shifted_cam_body(G, 0)), 0)))
        for i in range(1, 4):
            f.append((1_080_000 + i * 100_000, OCB_MHZ, -60, ocb(G, gn(G, body=shifted_cam_body(G, i)), i)))
        # C: raw 802.11 with an FCS; DENMs from a roadside unit, heading north
        fcs = []
        for i in range(5):
            fr = ocb(C, gn(C, port=2002, body=denm_body(C, seq=i)), i)
            fcs.append((1_000_000 + i * 100_000, 0, 0, fr + struct.pack("<I", zlib.crc32(fr) & 0xffffffff)))
        # Later: A sends WSMP and an encrypted packet, then a CAM stamped before all the others
        # with another station type; R sends a CAM with an out-of-range position
        later = []
        for i in range(3):
            later.append((2_000_000 + i * 100_000, OCB_MHZ, -55, ocb(A, WSMP, 50 + i)))
        later.append((2_500_000, OCB_MHZ, -55, ocb(A, encrypted(A), 60)))
        later.append((0, OCB_MHZ, -55, ocb(A, gn(A, station_type=15, lat=deg(-20.0),
                body=cam_body(A, station=0xa0000099, station_type=15, lat=deg(-20.0))), 61)))
        later.append((2_600_000, OCB_MHZ, -65, ocb(R, gn(R, lat=900000001), 62)))
        # Older than A's last CAM, so they only count: a DENM header on the CAM port, and a CAM
        # cut inside its reference position
        later.append((500_000, OCB_MHZ, -55, ocb(A, gn(A, body=cam_body(A, msg=1)), 64)))
        later.append((600_000, OCB_MHZ, -55, ocb(A, gn(A, body=cam_body(A, cut_bits=100)), 65)))
        # An older shifted CAM from A: counted, and A keeps the type its newer CAMs gave
        later.append((700_000, OCB_MHZ, -55, ocb(A, gn(A, body=shifted_cam_body(A, 9)), 67)))
        # An older DENM from C, with another cause: counted, not shown
        later.append((0, OCB_MHZ, -65, ocb(C, gn(C, port=2002, body=denm_body(C, seq=99, cause=9,
                subcause=9)), 66)))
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
        # The same CAMs before the AP and its client are seen, and a DENM from the AP and from
        # A: the AP's beacons and the client's to-DS data come after them
        forged = []
        for i in range(5):
            t = i * 100_000
            forged.append((t, OCB_MHZ, -30, ocb(AP, gn(AP), 300 + i)))
            forged.append((t + 10_000, OCB_MHZ, -30, ocb(CL, gn(CL), 400 + i)))
            forged.append((t + 20_000, OCB_MHZ, -55, ocb(A, gn(A), i)))
        forged.append((600_000, OCB_MHZ, -30, ocb(AP, gn(AP, port=2002), 310)))
        forged.append((610_000, OCB_MHZ, -55, ocb(A, gn(A, port=2002), 10)))
        infra = []
        for i in range(20):
            infra.append((1_000_000 + i * 102_400, AP_MHZ, -60, beacon(AP, i)))
            infra.append((1_000_000 + i * 102_400 + 10_000, AP_MHZ, -50, to_ds(CL, AP, 200 + i)))
        return {"0": (127, forged), "1": (127, infra)}
    if name in ("unsigned", "unsignedrate"):
        # A sends plain CAMs, C CAMs in an envelope around unsecured data, D plain DENMs, F plain
        # DENMs cut after their ITS header, H plain CAMs placed far from it.  J's are the same but
        # signed.  B's own CAMs are signed; it also sends an encrypted
        # packet and relays O's plain DENMs, as R2 does.  R sends only a plain IVIM port packet, E
        # only encrypted ones.  G repeats O's DENMs in its own plain packets, whole and cut after
        # the actionId.
        def round_of(t, seq):
            return [
                (t, OCB_MHZ, -55, ocb(A, gn(A), seq)),
                (t + 1_000, OCB_MHZ, -55, ocb(C, gn(C, sec="unsecured"), seq)),
                (t + 2_000, OCB_MHZ, -55, ocb(D, gn(D, port=2002, body=denm_body(D, seq=seq)), seq)),
                (t + 3_000, OCB_MHZ, -55, ocb(F, gn(F, port=2002, body=denm_body(F, seq=seq)[:7]), seq)),
                (t + 4_000, OCB_MHZ, -55, ocb(H, gn(H, body=shifted_cam_body(H, seq % 20)), seq)),
            ]
        f = []
        for i in range(5):
            t = 1_000_000 + i * 100_000
            f += round_of(t, i)
            f.append((t + 10_000, OCB_MHZ, -60, ocb(B, gn(B, sec="signed"), i)))
            f.append((t + 15_000, OCB_MHZ, -60, ocb(J, gn(J, sec="signed", body=shifted_cam_body(J, i)), i)))
            f.append((t + 20_000, OCB_MHZ, -60, ocb(B, encrypted(B), 100 + i)))
            f.append((t + 30_000, OCB_MHZ, -60, ocb(B, gn(B, origin=O, port=2002, ht=4, mhl=3), 200 + i)))
            f.append((t + 40_000, OCB_MHZ, -60, ocb(R2, gn(R2, origin=O, port=2002, ht=4, mhl=3), i)))
            f.append((t + 50_000, OCB_MHZ, -60, ocb(R, gn(R, port=2006, body=bytes(8)), i)))
            f.append((t + 60_000, OCB_MHZ, -60, ocb(E, encrypted(E), i)))
            repeated = denm_body(G, seq=i, originator=O)
            f.append((t + 70_000, OCB_MHZ, -60, ocb(G, gn(G, port=2002, body=repeated), i)))
            f.append((t + 80_000, OCB_MHZ, -60, ocb(G, gn(G, port=2002, body=repeated[:16]), 100 + i)))
        # The unsigned ones again, at 10 packets a second.  At one alert a second (up to 2 s
        # apart, as the limit counts whole seconds) and a retry a second, the fifth is raised
        # within 12 seconds; "unsignedrate" sends for 20
        later = []
        for i in range(50 if name == "unsignedrate" else 5):
            later += round_of(2_000_000 + i * 100_000, 10 + i)
        return {"0": (127, f), "1": (127, later)}
    raise SystemExit("unknown scenario " + name)

def write(outdir, name, built, in_order=True):
    for suffix, (dlt, frames) in built.items():
        if in_order:
            frames = sorted(frames, key=lambda x: x[0])
        with open("%s/%s-%s.pcap" % (outdir, name, suffix), "wb") as f:
            f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, dlt))
            for t, mhz, dbm, p in frames:
                if dlt == 127:
                    p = radiotap(mhz, dbm) + p
                f.write(struct.pack("<IIII", T0 + t // 1_000_000, t % 1_000_000, len(p), len(p)) + p)
        print("%s-%s: %d frames" % (name, suffix, len(frames)))

if __name__ == "__main__":
    write(sys.argv[2], sys.argv[1], build(sys.argv[1]))
