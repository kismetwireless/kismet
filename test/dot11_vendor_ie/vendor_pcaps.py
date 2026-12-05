# Test pcap (DLT 105) of beacons with a short vendor element (IE 221) before the RSN element, one
# access point per vendor case in the IE dissector, plus controls.  A vendor element too short for
# its own decoder must be skipped, not end the IE parse: the later RSN element must still be seen.
# Usage: vendor_pcaps.py <outfile> [sweep]
# "sweep" writes every frame cut at every captured length (original length kept) instead.
# Prints "<ap mac> <name> <expected beacon_info>" per access point ("-": not checked).
# Locally administered MACs and generic SSIDs only.
import struct, sys

BC = b"\xff" * 6
RATES = b"\x01\x08\x82\x84\x8b\x96\x0c\x12\x18\x24"
RSN = b"\x30\x14\x01\x00\x00\x0f\xac\x04\x01\x00\x00\x0f\xac\x04\x01\x00\x00\x0f\xac\x02\x00\x00"
T0 = 1_790_000_000

def vendor(oui, tag):
    body = bytes.fromhex(oui) + tag
    return bytes([221, len(body)]) + body

# name: (vendor element, expected beacon_info)
APS = [
    ("control",       b"", None),
    ("cisco_mfp",     vendor("004096", b"\x14"), None),      # client MFP subtype, no MFP byte
    ("aruba",         vendor("000b86", b"\x01"), None),      # name subtype, no sub field
    ("mojo",          vendor("001174", b""), None),          # OUI only, so type 0
    ("extreme",       vendor("001977", b"\x21"), None),
    ("extreme_name",  vendor("001977", b"\x21\x01\x00\x09"), None),    # name length past the end
    ("fortinet",      vendor("00090f", b"\x0a"), None),
    ("fortinet_name", vendor("00090f", b"\x0a\x0a\x01\x09ap"), None),
    ("mist",          vendor("5c5b35", b"\x01"), None),
    ("ruckus",        vendor("001392", b"\x03"), None),
    ("aruba_valid",   vendor("000b86", b"\x01\x03\x00vendor-ap"), "vendor-ap"),
]

def ap_mac(n): return bytes([0x02, 0, 0, 0, 0x22, n + 1])

def beacon(n, name, seq):
    ssid = ("vendor-" + name).encode()
    a = ap_mac(n)
    return (struct.pack("<BBH", 0x80, 0, 0) + BC + a + a + struct.pack("<H", (seq & 0xfff) << 4) +
            struct.pack("<QHH", 50_000_000 + seq * 102_400, 100, 0x0411) +
            b"\x00" + bytes([len(ssid)]) + ssid + RATES + b"\x03\x01\x06" + APS[n][1] + RSN)

sweep = len(sys.argv) > 2 and sys.argv[2] == "sweep"
with open(sys.argv[1], "wb") as f:
    f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 105))
    t = 0
    for n, (name, _, _) in enumerate(APS):
        p = beacon(n, name, 0)
        for c in (range(len(p) + 1) if sweep else [len(p)]):
            f.write(struct.pack("<IIII", T0 + t // 1_000_000, t % 1_000_000, c, len(p)) + p[:c])
            t += 1000

for n, (name, _, info) in enumerate(APS):
    print("%s %s %s" % (":".join("%02x" % b for b in ap_mac(n)), name, "-" if info is None else info))
