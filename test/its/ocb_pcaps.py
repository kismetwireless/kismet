# Test pcaps (radiotap, DLT 127) for 802.11 OCB (802.11p / ITS-G5) stations: data frames and
# Timing Advertisements with the wildcard BSSID, next to an AP, its client and a WDS link that
# share addresses with them.  Usage: ocb_pcaps.py <scenario> <outdir>
# Writes <scenario>-0.pcap (read at full speed) and, for scenarios with a second phase,
# <scenario>-1.pcap (read throttled, so it follows every frame of the first).
# Locally administered MACs and generic names only.
import struct, sys

def mac(s): return bytes.fromhex(s.replace(":", ""))
BC = mac("ff:ff:ff:ff:ff:ff")
STA1 = mac("02:00:00:00:45:11")     # OCB, GeoNetworking
STA2 = mac("02:00:00:00:45:12")     # OCB, WSMP and IPv6
DST3 = mac("06:00:00:00:45:13")     # receives unicast OCB frames only
TA4 = mac("02:00:00:00:45:14")      # Timing Advertisements only
AP = mac("02:00:00:00:45:21")
CL = mac("06:00:00:00:45:22")
X = mac("02:00:00:00:45:31")        # OCB first, then beacons
Y = mac("06:00:00:00:45:32")        # OCB first, then client data
W = mac("02:00:00:00:45:41")        # WDS source address
WRA = mac("02:00:00:00:45:42")
WTA = mac("02:00:00:00:45:43")
NOTA_BSS = mac("02:00:00:00:45:51")  # BSSID of subtype 6 frames outside OCB
NOTA = mac("02:00:00:00:45:52")
TA_SHORT = mac("02:00:00:00:45:53")
NOTA_SHORT = mac("02:00:00:00:45:54")
TA_FULL = mac("02:00:00:00:45:55")
TA_DUP = mac("02:00:00:00:45:61")
FILLER = mac("02:00:00:00:45:62")
OCB_AP = mac("02:00:00:00:45:33")   # OCB first, then beacons on another channel
OCB_CL = mac("06:00:00:00:45:34")   # OCB first, then to-DS data to OCB_AP
OCB_DST = mac("06:00:00:00:45:35")  # OCB first, then receives a probe response from OCB_AP
OCB_NOFREQ = mac("02:00:00:00:45:36")  # OCB first, then beacons without a frequency
T0 = 1_790_000_000

OCB_MHZ = 5900      # ITS-G5 control channel, 10 MHz
AP_MHZ = 5180

# Radiotap: channel (5 GHz OFDM, half rate for 10 MHz) and dBm antenna signal
def radiotap(mhz, dbm):
    if mhz is None:
        # Signal only, no channel field: a frame without a frequency
        return struct.pack("<BBHIb", 0, 0, 9, 1 << 5, dbm)
    flags = 0x0140 | (0x4000 if mhz >= 5850 else 0)
    return struct.pack("<BBHI", 0, 0, 13, (1 << 3) | (1 << 5)) + struct.pack("<HHb", mhz, flags, dbm)

def hdr(fc0, fc1, a1, a2, a3, seq):
    return struct.pack("<BBH", fc0, fc1, 0) + a1 + a2 + a3 + struct.pack("<H", (seq & 0xfff) << 4)

def snap(ethertype, body): return b"\xaa\xaa\x03\x00\x00\x00" + struct.pack(">H", ethertype) + body

# GeoNetworking basic header (version 1, common header next, lifetime, RHL 1), a single-hop
# broadcast common header (BTP-B, payload length 4), a zero SHB extended header and a BTP-B
# header to port 0 (no facility message)
GN = b"\x11\x00\x1a\x01" + b"\x20\x50\x02\x00\x00\x04\x01\x00" + bytes(28) + b"\x00\x00\x00\x00"
WSMP = b"\x03\x00\x80\x20" + bytes(16)
IPV6 = b"\x60\x00\x00\x00\x00\x08\x11\xff" + bytes(40)

def qos_data(src, dst, seq, ethertype, body):
    return hdr(0x88, 0x00, dst, src, BC, seq) + b"\x00\x00" + snap(ethertype, body)

def data(src, dst, seq, ethertype, body):
    return hdr(0x08, 0x00, dst, src, BC, seq) + snap(ethertype, body)

# Timestamp, capability, Time Advertisement element (timing capabilities 0)
def timing_adv(src, seq):
    return hdr(0x60, 0x00, BC, src, BC, seq) + struct.pack("<QH", 1000 + seq, 0) + b"\x45\x01\x00"

SSID = b"its-test-ap"
def beacon(src, seq, dst=BC, fc0=0x80):
    return (hdr(fc0, 0x00, dst, src, src, seq) + struct.pack("<QHH", 50_000 + seq * 102_400, 100, 0x0001) +
            b"\x00" + bytes([len(SSID)]) + SSID + b"\x01\x08\x8c\x12\x98\x24\xb0\x48\x60\x6c")

def probe_resp(src, dst, seq): return beacon(src, seq, dst, 0x50)

def to_ds(src, bssid, seq):
    return hdr(0x08, 0x01, bssid, src, bssid, seq) + snap(0x0800, bytes(28))

# Four-address frame from WTA to WRA carrying W's traffic
def wds(seq):
    return hdr(0x08, 0x03, WRA, WTA, BC, seq) + W + snap(0x0800, bytes(28))

def ocb_frames(src, dbm, start, n=10):
    out = []
    for i in range(n):
        out.append((start + i * 100_000, OCB_MHZ, dbm, qos_data(src, BC, i, 0x8947, GN)))
        out.append((start + i * 100_000 + 50_000, OCB_MHZ, dbm, timing_adv(src, 100 + i)))
    return out

def infra(start):
    out = []
    for i in range(20):
        out.append((start + i * 102_400, AP_MHZ, -60, beacon(AP, i)))
        out.append((start + i * 102_400 + 10_000, AP_MHZ, -50, to_ds(CL, AP, 200 + i)))
    return out

def build(name):
    if name == "ocb":
        f = []
        for i in range(10):
            t = i * 100_000
            f.append((t, OCB_MHZ, -55, qos_data(STA1, BC, i, 0x8947, GN)))
            f.append((t + 10_000, OCB_MHZ, -65, data(STA2, BC, i, 0x88dc, WSMP)))
            f.append((t + 20_000, OCB_MHZ, -65, qos_data(STA2, BC, 100 + i, 0x86dd, IPV6)))
            f.append((t + 30_000, OCB_MHZ, -55, qos_data(STA1, DST3, 200 + i, 0x8947, GN)))
            f.append((t + 40_000, OCB_MHZ, -70, timing_adv(TA4, i)))
        return [f]
    if name == "forged":
        # The AP and its client first; then OCB frames claiming their addresses, louder, and a
        # real OCB station
        return [infra(0), ocb_frames(AP, -30, 0) + ocb_frames(CL, -30, 25_000) + ocb_frames(STA1, -55, 50_000)]
    if name == "subtype6":
        # Management subtype 6 outside OCB (a BSSID in address 3), full and header-only; an OCB
        # Timing Advertisement cut inside its fixed fields; a complete one
        full = timing_adv(NOTA, 0)
        f = [(0, OCB_MHZ, -60, hdr(0x60, 0x00, BC, NOTA, NOTA_BSS, 0) + full[24:])]
        f.append((10_000, OCB_MHZ, -60, hdr(0x60, 0x00, BC, NOTA_SHORT, NOTA_BSS, 1)))
        f.append((20_000, OCB_MHZ, -60, timing_adv(TA_SHORT, 2)[:24 + 5]))
        f.append((30_000, OCB_MHZ, -60, timing_adv(TA_FULL, 3)))
        return [f]
    if name == "dupes_ta":
        # The same Timing Advertisements from two sources; the second, quieter source starts
        # with an unrelated frame so its copies arrive after the originals, within the dedupe age
        tas = [timing_adv(TA_DUP, i) for i in range(5)]
        first = [(i * 100_000, OCB_MHZ, -70, p) for i, p in enumerate(tas)]
        second = [(0, AP_MHZ, -60, beacon(FILLER, 0))]
        second += [((i + 1) * 100_000, OCB_MHZ, -45, p) for i, p in enumerate(tas)]
        return [first, second]
    if name == "order":
        # X and Y send OCB frames first; then X beacons and Y sends to-DS data, then more OCB
        later = []
        for i in range(10):
            later.append((i * 102_400, AP_MHZ, -60, beacon(X, i)))
            later.append((i * 102_400 + 10_000, AP_MHZ, -50, to_ds(Y, AP, 300 + i)))
        later += ocb_frames(X, -30, 2_000_000) + ocb_frames(Y, -30, 2_025_000)
        return [ocb_frames(X, -40, 0) + ocb_frames(Y, -40, 25_000), later]
    if name == "ocb_ap":
        # OCB stations on 5900 MHz, then one beacons on 5180 MHz (no DS Parameter Set), one sends
        # it to-DS data and one receives its probe response; one beacons with no frequency in
        # its radiotap header; then OCB frames from all of them again.  STA1 stays an OCB
        # station throughout.
        later = []
        for i in range(10):
            later.append((i * 102_400, AP_MHZ, -60, beacon(OCB_AP, i)))
            later.append((i * 102_400 + 10_000, AP_MHZ, -50, to_ds(OCB_CL, OCB_AP, 300 + i)))
            later.append((i * 102_400 + 30_000, None, -60, beacon(OCB_NOFREQ, i)))
        later.append((20_000, AP_MHZ, -60, probe_resp(OCB_AP, OCB_DST, 400)))
        later += ocb_frames(OCB_AP, -30, 2_000_000) + ocb_frames(OCB_CL, -30, 2_025_000)
        later += ocb_frames(OCB_DST, -30, 2_050_000) + ocb_frames(STA1, -55, 2_075_000)
        later += ocb_frames(OCB_NOFREQ, -30, 2_060_000)
        first = ocb_frames(OCB_AP, -40, 0) + ocb_frames(OCB_CL, -40, 25_000)
        first += ocb_frames(OCB_DST, -40, 50_000) + ocb_frames(STA1, -55, 75_000)
        first += ocb_frames(OCB_NOFREQ, -40, 60_000)
        return [first, later]
    if name == "wds":
        return [[(i * 100_000, AP_MHZ, -60, wds(i)) for i in range(10)], ocb_frames(W, -30, 0)]
    if name == "logs":
        # OCB stations and an AP for the WiGLE CSV, which must list the AP only
        # OCB frames claiming the AP's address must add no rows
        f = ocb_frames(STA1, -55, 0) + ocb_frames(TA4, -70, 25_000)
        f += [(i * 102_400 + 5_000, AP_MHZ, -60, beacon(AP, i)) for i in range(20)]
        f += ocb_frames(AP, -30, 60_000)
        return [f]
    raise SystemExit("unknown scenario " + name)

name, outdir = sys.argv[1], sys.argv[2]
for n, frames in enumerate(build(name)):
    frames = sorted(frames, key=lambda x: x[0])
    with open("%s/%s-%d.pcap" % (outdir, name, n), "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 127))
        for t, mhz, dbm, p in frames:
            p = radiotap(mhz, dbm) + p
            f.write(struct.pack("<IIII", T0 + t // 1_000_000, t % 1_000_000, len(p), len(p)) + p)
    print("%s-%d: %d frames" % (name, n, len(frames)))
