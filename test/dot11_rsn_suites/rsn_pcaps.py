# Test pcap (DLT 105) of beacons whose RSN (IE 48) or WPA1 (IE 221 00:50:f2:01) elements list
# standard, Wi-Fi Alliance, vendor and unassigned cipher and AKM suites, one access point each.
# Usage: rsn_pcaps.py <outfile>.  Locally administered MACs and generic SSIDs only.
import struct, sys

BC = b"\xff" * 6
RATES = b"\x01\x08\x82\x84\x8b\x96\x0c\x12\x18\x24"
T0 = 1_790_000_000     # capture epoch
BI = 102_400           # beacon interval in us

IEEE = b"\x00\x0f\xac"
WFA = b"\x50\x6f\x9a"
MS = b"\x00\x50\xf2"
VEND = b"\x02\x00\x01"  # not a suite OUI

def suites(*s): return struct.pack("<H", len(s)) + b"".join(o + bytes([t]) for o, t in s)

def rsn(group, pairwise, akm):
    body = struct.pack("<H", 1) + group[0] + bytes([group[1]]) + suites(*pairwise) + suites(*akm) + b"\x00\x00"
    return bytes([48, len(body)]) + body

def wpa1(group, pairwise, akm):
    body = MS + b"\x01" + struct.pack("<H", 1) + group[0] + bytes([group[1]]) + suites(*pairwise) + suites(*akm)
    return bytes([221, len(body)]) + body

CCMP = (IEEE, 4)
PSK = (IEEE, 2)
SAE = (IEEE, 8)

# name: element(s) per beacon; a list alternates between its entries
APS = [
    ("std",             rsn(CCMP, [CCMP], [PSK])),
    ("vendor_pairwise", rsn(CCMP, [(VEND, 4)], [PSK])),
    ("vendor_group",    rsn((VEND, 4), [CCMP], [PSK])),
    ("vendor_akm",      rsn(CCMP, [CCMP], [(VEND, 2)])),
    ("unknown_cipher",  rsn(CCMP, [(IEEE, 0x20)], [PSK])),
    ("unknown_akm",     rsn(CCMP, [CCMP], [(IEEE, 0x40)])),
    ("wfa_osen",        rsn(CCMP, [CCMP], [(WFA, 1)])),
    ("wfa_dpp",         rsn(CCMP, [CCMP], [(WFA, 2)])),
    ("sae_ext_key",     rsn(CCMP, [CCMP], [(IEEE, 24)])),
    ("ft_1x_sha384",    rsn(CCMP, [CCMP], [(IEEE, 22)])),
    ("1x_sha384",       rsn(CCMP, [CCMP], [(IEEE, 23)])),
    ("all_unknown",     rsn((VEND, 4), [(VEND, 4)], [(VEND, 2)])),
    ("wpa1",            wpa1((MS, 2), [(MS, 2)], [(MS, 2)])),
    ("wpa1_foreign",    wpa1((IEEE, 2), [(IEEE, 2)], [(IEEE, 2)])),
    # only an extra vendor AKM comes and goes: no encryption change alert
    ("flap_unknown",    [rsn(CCMP, [CCMP], [PSK]), rsn(CCMP, [CCMP], [PSK, (VEND, 0)])]),
    # PSK to SAE and back: an encryption change alert
    ("flap_known",      [rsn(CCMP, [CCMP], [PSK]), rsn(CCMP, [CCMP], [SAE])]),
]

def ap_mac(n): return bytes([0x02, 0, 0, 0, 0x48, n + 1])

def beacon(n, name, seq, element):
    ssid = ("rsn-" + name).encode()
    a = ap_mac(n)
    hdr = struct.pack("<BBH", 0x80, 0, 0) + BC + a + a + struct.pack("<H", (seq & 0xfff) << 4)
    body = struct.pack("<QHH", 50_000_000 + seq * BI, 100, 0x0411)
    return hdr + body + b"\x00" + bytes([len(ssid)]) + ssid + RATES + b"\x03\x01\x06" + element

frames = []
for n, (name, element) in enumerate(APS):
    elements = element if isinstance(element, list) else [element]
    for i in range(10):
        frames.append((i * BI + n * 1000, beacon(n, name, i, elements[i % len(elements)])))
frames.sort(key=lambda x: x[0])

with open(sys.argv[1], "wb") as f:
    f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 105))
    for t, p in frames:
        f.write(struct.pack("<IIII", T0 + t // 1_000_000, t % 1_000_000, len(p), len(p)) + p)

for n, (name, _) in enumerate(APS):
    print("%s %s" % (":".join("%02x" % b for b in ap_mac(n)), name))
