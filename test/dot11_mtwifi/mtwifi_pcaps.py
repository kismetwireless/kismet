# Test pcaps for the 802.11 association request checks: client capabilities taken from
# (re)association requests, and NOCLIENTMFP for a client without MFP joining a BSS that
# advertises MFP capable (MFPC=1).  Raw 802.11 (DLT 105), no FCS.
# Usage: mtwifi_pcaps.py <scenario> <outdir>
# Locally administered MACs and the SSID "test-net" only.
import struct, sys

BC = b"\xff" * 6
RATES = b"\x01\x08\x82\x84\x8b\x96\x0c\x12\x18\x24"
SSID = b"test-net"
T0 = 1_790_000_000     # capture epoch
MS = 1000
DLT_IEEE802_11 = 105

def dev(n): return bytes([0x02, 0x00, 0x5e, 0x10, 0x00, n])
AP = dev(0x01)
CLIENT = dev(0x10)

# RSN capabilities: MFPR bit 6, MFPC bit 7 (802.11-2020 9.4.2.24.4)
MFPC = 0x0080
MFPR = 0x0040

class Seq:
    n = 0
    @classmethod
    def next(cls):
        cls.n = (cls.n + 1) & 0xfff
        return cls.n

def hdr(fc, a1, a2, a3):
    return struct.pack("<BBH", fc, 0, 0) + a1 + a2 + a3 + struct.pack("<H", Seq.next() << 4)

def ie(num, body): return bytes([num, len(body)]) + body

def rsn_ie(caps):
    # version 1, group CCMP, one pairwise CCMP, one AKM PSK, capabilities
    return ie(48, struct.pack("<H", 1) + b"\x00\x0f\xac\x04" + struct.pack("<H", 1) + b"\x00\x0f\xac\x04" +
              struct.pack("<H", 1) + b"\x00\x0f\xac\x02" + struct.pack("<H", caps))

# ESS + privacy
CAPABILITY = 0x0011

def beacon(t, ssid, caps):
    body = struct.pack("<QHH", 50_000_000 + t, 100, CAPABILITY) + ie(0, ssid) + RATES + ie(3, b"\x06") + rsn_ie(caps)
    return (t, hdr(0x80, BC, AP, AP) + body)

def probe_resp(t, ssid, caps):
    body = struct.pack("<QHH", 50_000_000 + t, 100, CAPABILITY) + ie(0, ssid) + RATES + ie(3, b"\x06") + rsn_ie(caps)
    return (t, hdr(0x50, CLIENT, AP, AP) + body)

def probe_req(t, ssid):
    return (t, hdr(0x40, BC, CLIENT, BC) + ie(0, ssid) + RATES)

# Power capability: minimum and maximum transmit power, dBm
POWER_MIN = 3
POWER_MAX = 20

# ssid None leaves the SSID element out
def client_ies(caps, extra=b"", ssid=SSID):
    return (b"" if ssid is None else ie(0, ssid)) + RATES + ie(33, bytes([POWER_MIN, POWER_MAX])) + rsn_ie(caps) + extra

def assoc_req(t, caps, extra=b"", ssid=SSID):
    return (t, hdr(0x00, AP, CLIENT, AP) + struct.pack("<HH", CAPABILITY, 10) + client_ies(caps, extra, ssid))

def reassoc_req(t, caps, extra=b""):
    # the current AP field names the BSS it roams from; here the same one
    return (t, hdr(0x20, AP, CLIENT, AP) + struct.pack("<HH", CAPABILITY, 10) + AP + client_ies(caps, extra))

def beacons(ssid, caps, count=20, start=0):
    return [beacon(start + i * 102_400, ssid, caps) for i in range(count)]

# A mobility domain element must hold 3 bytes; 1 makes the IE dissector fail after the RSN
# element was read
BAD_MOBILITY = ie(54, b"\x01")

def build(name):
    t = 2_500 * MS
    if name == "assoc_mfpc_bss":
        return beacons(SSID, MFPC) + [assoc_req(t, 0)]
    if name == "reassoc_mfpc_bss":
        return beacons(SSID, MFPC) + [reassoc_req(t, 0)]
    if name == "assoc_mfpr_bss":
        return beacons(SSID, MFPC | MFPR) + [assoc_req(t, 0)]
    if name == "hidden_probe_resp":
        # hidden beacons without MFP; the probe response for the name advertises it
        return beacons(b"", 0) + [probe_req(t - 10 * MS, SSID), probe_resp(t - 9 * MS, SSID, MFPC), assoc_req(t, 0)]
    if name == "hidden_beacon":
        # hidden beacons only: the last beacon stands for the BSS
        return beacons(b"", MFPC) + [assoc_req(t, 0)]
    if name == "assoc_nomfp_bss":
        return beacons(SSID, 0) + [assoc_req(t, 0)]
    if name == "reassoc_nomfp_bss":
        return beacons(SSID, 0) + [reassoc_req(t, 0)]
    if name == "assoc_client_mfpc":
        return beacons(SSID, MFPC) + [assoc_req(t, MFPC)]
    if name == "assoc_unknown_bss":
        # no beacon or probe response seen from the BSS
        return [assoc_req(t, 0)]
    if name in ("assoc_other_ssid", "assoc_no_ssid"):
        # beacons without MFP, then a probe response for another SSID with it, which the BSS's
        # last beaconed record keeps while the beacons don't change
        frames = beacons(SSID, 0, 10) + [probe_resp(t - 1_000 * MS, b"other-net", MFPC)] + \
            beacons(SSID, 0, 10, start=t - 900 * MS)
        return frames + [assoc_req(t, 0, ssid=b"third-net" if name == "assoc_other_ssid" else None)]
    if name == "assoc_bad_ie":
        return beacons(SSID, MFPC) + [assoc_req(t, 0, BAD_MOBILITY)]
    raise SystemExit("unknown scenario " + name)

def write(name, outdir):
    frames = sorted(build(name), key=lambda f: f[0])
    with open("%s/%s.pcap" % (outdir, name), "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, DLT_IEEE802_11))
        for t, data in frames:
            f.write(struct.pack("<IIII", T0 + t // 1_000_000, t % 1_000_000, len(data), len(data)) + data)

if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("usage: mtwifi_pcaps.py <scenario> <outdir>")
    write(sys.argv[1], sys.argv[2])
