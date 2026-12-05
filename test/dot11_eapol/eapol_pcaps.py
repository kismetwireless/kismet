# Test pcaps (DLT 105) of EAPOL frames whose 802.1X header declares more or less than the frame
# carries, for the RTL8195 long key alert: a beacon and a client probe request so both devices
# exist, then one from-DS EAPOL frame.
# Usage: eapol_pcaps.py <scenario> <outfile> [sweep]
# "sweep" writes every frame cut at every captured length (original length kept) instead.
# Locally administered MACs and generic SSIDs only.
import struct, sys

BC = b"\xff" * 6
AP = bytes.fromhex("020000005701")
CL = bytes.fromhex("060000005702")
SSID = b"eapol-test"
RATES = b"\x01\x08\x82\x84\x8b\x96\x0c\x12\x18\x24"
RSN = b"\x30\x14\x01\x00\x00\x0f\xac\x04\x01\x00\x00\x0f\xac\x04\x01\x00\x00\x0f\xac\x02\x00\x00"
T0 = 1_790_000_000
LLC = b"\xaa\xaa\x03\x00\x00\x00\x88\x8e"

def hdr(fc, flags, a1, a2, a3, seq):
    return struct.pack("<BBH", fc, flags, 0) + a1 + a2 + a3 + struct.pack("<H", (seq & 0xfff) << 4)

def beacon(seq):
    return (hdr(0x80, 0, BC, AP, AP, seq) + struct.pack("<QHH", 50_000_000 + seq * 102_400, 100, 0x0411) +
            b"\x00" + bytes([len(SSID)]) + SSID + RATES + b"\x03\x01\x06" + RSN)

def probe(seq):
    return hdr(0x40, 0, BC, CL, BC, seq) + b"\x00\x00" + RATES

def key_m1(key_data=b""):
    # RSN key descriptor, HMAC-SHA1/AES, pairwise, ack: message 1
    return (struct.pack(">BHH", 2, 0x008a, 16) + struct.pack(">Q", 1) + bytes(range(32)) +
            b"\x00" * (16 + 8 + 8 + 16) + struct.pack(">H", len(key_data)) + key_data)

def eapol(dot1x_type, declared, body):
    # from-DS data frame AP to client
    return hdr(0x08, 0x02, CL, AP, AP, 2) + LLC + struct.pack(">BBH", 2, dot1x_type, declared) + body

M1 = key_m1()
# A full key frame over 512 bytes: key data of 21 filler KDEs
LONG = key_m1(b"".join(b"\xdd\x18\x02\x00\x01\x00" + bytes(20) for _ in range(21)))

# scenario: (EAPOL frame, alert expected)
SCENARIOS = {
    "truncated":     (eapol(3, 1000, M1), True),     # declares 1000 bytes, carries a 95 byte key
    "truncated_max": (eapol(3, 0xffff, M1[:20]), True),
    "long":          (eapol(3, len(LONG), LONG), True),
    "boundary":      (eapol(3, 512, M1), False),     # 512 is the largest length allowed
    "normal":        (eapol(3, len(M1), M1), False),
    "eap_truncated": (eapol(0, 1000, b"\x01\x01\x00\x05\x01"), False),   # EAP packet, not a key
    "short_header":  (hdr(0x08, 0x02, CL, AP, AP, 2) + LLC + b"\x02\x03", False),
}

def write(scenario, path, sweep):
    frames = [beacon(0), probe(1), SCENARIOS[scenario][0]]
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 105))
        t = 0
        for p in frames:
            for c in (range(len(p) + 1) if sweep else [len(p)]):
                f.write(struct.pack("<IIII", T0 + t // 1_000_000, t % 1_000_000, c, len(p)) + p[:c])
                t += 1000

if __name__ == "__main__":
    if len(sys.argv) == 2 and sys.argv[1] == "list":
        for name, (_, alert) in SCENARIOS.items():
            print(name, "alert" if alert else "none")
        sys.exit(0)
    write(sys.argv[1], sys.argv[2], len(sys.argv) > 3 and sys.argv[3] == "sweep")
