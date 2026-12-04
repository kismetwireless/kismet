# Test pcaps (DLT 105) for the 802.11r mobility domain element (IE 54) next to the RSN element
# (IE 48), in beacons and probe requests.  Usage: mobility_pcaps.py <scenario> <outdir>
# Locally administered MACs and generic SSIDs only.
import struct, sys

def mac(s): return bytes.fromhex(s.replace(":", ""))
BC = mac("ff:ff:ff:ff:ff:ff")
AP = mac("02:00:00:00:36:01")
CL = mac("06:00:00:00:36:02")
SSID = b"mdie-test"
RATES = b"\x01\x08\x82\x84\x8b\x96\x0c\x12\x18\x24"
T0 = 1_790_000_000     # capture epoch
BI = 102_400           # beacon interval in us

# RSN version 1, CCMP group and pairwise, PSK; its first three bytes would read as domain 0x0001
RSN = b"\x30\x14\x01\x00\x00\x0f\xac\x04\x01\x00\x00\x0f\xac\x04\x01\x00\x00\x0f\xac\x02\x00\x00"
# mobility domain 0xa55a, FT over DS
MDIE = b"\x36\x03\x5a\xa5\x01"

def hdr(fc, a1, a2, a3, seq):
    return struct.pack("<BBH", fc, 0, 0) + a1 + a2 + a3 + struct.pack("<H", (seq & 0xfff) << 4)

def ies(extra): return b"\x00" + bytes([len(SSID)]) + SSID + RATES + b"\x03\x01\x06" + extra

def beacon(seq, extra):
    return hdr(0x80, BC, AP, AP, seq) + struct.pack("<QHH", 50_000_000 + seq * BI, 100, 0x0411) + ies(extra)

def probe_req(seq, extra): return hdr(0x40, BC, CL, BC, seq) + ies(extra)

def build(name):
    extra = {
        "rsn":      RSN,            # WPA2 without 802.11r: no mobility domain
        "rsn_mdie": RSN + MDIE,     # 802.11r in the usual order
        "mdie_rsn": MDIE + RSN,     # 802.11r with the RSN element after it
        "mdie":     MDIE,           # open network with a mobility domain
    }.get(name)
    if extra is None:
        raise SystemExit("unknown scenario " + name)
    frames = [(i * BI, beacon(i, extra)) for i in range(20)]
    frames += [(i * BI + 5000, probe_req(100 + i, extra)) for i in range(5)]
    return [frames]

name, outdir = sys.argv[1], sys.argv[2]
for n, frames in enumerate(build(name)):
    frames = sorted(frames, key=lambda x: x[0])
    with open("%s/%s-%d.pcap" % (outdir, name, n), "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 105))
        for t, p in frames:
            f.write(struct.pack("<IIII", T0 + t // 1_000_000, t % 1_000_000, len(p), len(p)) + p)
    print("%s-%d: %d frames" % (name, n, len(frames)))
