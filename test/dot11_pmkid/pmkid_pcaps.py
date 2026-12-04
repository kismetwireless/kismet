# Test pcap (DLT 105) of EAPOL message 1 frames carrying PMKID KDEs of good and bad lengths, one
# access point each, with a beacon and a client probe request so both devices exist.
# Usage: pmkid_pcaps.py <outfile> [sweep]
# "sweep" writes every frame cut at every captured length (original length kept) instead.
# Locally administered MACs and generic SSIDs only.
import struct, sys

BC = b"\xff" * 6
RATES = b"\x01\x08\x82\x84\x8b\x96\x0c\x12\x18\x24"
RSN = b"\x30\x14\x01\x00\x00\x0f\xac\x04\x01\x00\x00\x0f\xac\x04\x01\x00\x00\x0f\xac\x02\x00\x00"
T0 = 1_790_000_000
GOOD = bytes(range(0xa0, 0xb0))     # the 16 byte PMKID the API must serve
BAD = b"\x5a"

def kde(pmkid, tag_len=None):
    body = b"\x00\x0f\xac\x04" + pmkid
    return bytes([221, len(body) if tag_len is None else tag_len]) + body

# name: key data of each message 1, in order
APS = [
    ("valid",           [kde(GOOD)]),
    ("empty",           [kde(b"")]),
    ("short1",          [kde(BAD)]),
    ("short15",         [kde(BAD * 15)]),
    ("long17",          [kde(BAD * 17)]),
    ("long32",          [kde(BAD * 32)]),
    # KDE length claims 20 but the key data ends after 10 PMKID bytes
    ("truncated",       [kde(BAD * 10, tag_len=20)]),
    # a bad PMKID first must not take the slot from a later good one
    ("short_then_valid", [kde(BAD * 15), kde(GOOD)]),
    ("long_then_valid",  [kde(BAD * 24), kde(GOOD)]),
]

def ap_mac(n): return bytes([0x02, 0, 0, 0, 0x40, n + 1])
def cl_mac(n): return bytes([0x06, 0, 0, 0, 0x40, n + 1])

def hdr(fc, flags, a1, a2, a3, seq):
    return struct.pack("<BBH", fc, flags, 0) + a1 + a2 + a3 + struct.pack("<H", (seq & 0xfff) << 4)

def beacon(n, name, seq):
    ssid = ("pmkid-" + name).encode()
    a = ap_mac(n)
    return (hdr(0x80, 0, BC, a, a, seq) + struct.pack("<QHH", 50_000_000 + seq * 102_400, 100, 0x0411) +
            b"\x00" + bytes([len(ssid)]) + ssid + RATES + b"\x03\x01\x06" + RSN)

def probe(n, seq):
    return hdr(0x40, 0, BC, cl_mac(n), BC, seq) + b"\x00\x00" + RATES

def eapol_m1(n, seq, key_data, replay):
    # RSN key descriptor, HMAC-SHA1/AES, pairwise, ack: message 1
    key = (struct.pack(">BHH", 2, 0x008a, 16) + struct.pack(">Q", replay) + bytes(range(32)) +
           b"\x00" * (16 + 8 + 8 + 16) + struct.pack(">H", len(key_data)) + key_data)
    dot1x = struct.pack(">BBH", 2, 3, len(key)) + key
    a = ap_mac(n)
    # from-DS data frame AP to client
    return hdr(0x08, 0x02, cl_mac(n), a, a, seq) + b"\xaa\xaa\x03\x00\x00\x00\x88\x8e" + dot1x

frames = []
for n, (name, kds) in enumerate(APS):
    t = n * 100_000
    frames.append((t, beacon(n, name, 0)))
    frames.append((t + 1000, probe(n, 1)))
    for i, kd in enumerate(kds):
        frames.append((t + 2000 + i * 1000, eapol_m1(n, 2 + i, kd, i + 1)))

sweep = len(sys.argv) > 2 and sys.argv[2] == "sweep"
with open(sys.argv[1], "wb") as f:
    f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 105))
    t = 0
    for _, p in frames:
        cuts = range(len(p) + 1) if sweep else [len(p)]
        for c in cuts:
            f.write(struct.pack("<IIII", T0 + t // 1_000_000, t % 1_000_000, c, len(p)) + p[:c])
            t += 1000

for n, (name, _) in enumerate(APS):
    print("%s %s" % (":".join("%02x" % b for b in ap_mac(n)), name))
