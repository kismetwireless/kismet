# Test pcaps (radiotap, DLT 127) for 802.11 OCB (802.11p / ITS-G5) stations: data frames and
# Timing Advertisements with the wildcard BSSID, next to an AP, its client and a WDS link that
# share addresses with them.  Usage: ocb_pcaps.py <scenario> <outdir>
# Writes <scenario>-0.pcap (read at full speed) and, for scenarios with a second phase,
# <scenario>-1.pcap (read throttled, so it follows every frame of the first).
# Locally administered MACs and generic names only.
import os, struct, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gen_its as g
import gen_uper as u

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
RX_ONLY = mac("02:00:00:00:45:37")  # CAMs; forged frames to it and naming it as BSSID; CAMs
FORGER = mac("02:00:00:00:45:38")   # sends the forged frames
MOVER = mac("06:00:00:00:45:39")    # CAMs; a forged deauth to it, then its own association
OCB_WDS = mac("02:00:00:00:45:44")  # OCB first, then a WDS transmitter, a beacon and null data
WDS_NAMED = mac("02:00:00:00:45:45")  # OCB first, named as a WDS source (addr4), then associates
# CAMs, then named by one forged frame from FORGER: as the BSSID of a beacon, of a probe
# response, of an IBSS beacon, as the receiver of a WDS frame, as the BSSID of a beacon whose
# SSID trips the format string, AP spoof and SSID canary alerts, as the BSSID (addr1) of to-DS
# data, as the receiver of ad-hoc data, and as the destination (addr3) and source (addr4) of
# WDS frames
NAMED = [mac("02:00:00:00:45:7%x" % i) for i in (1, 2, 3, 4, 5, 6, 7, 0xa, 0xb)]
NAMED_DST = mac("02:00:00:00:45:79")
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

# Four-address frame from ta (WTA by default) to WRA carrying the traffic of src (W by default)
def wds(seq, src=W, ta=WTA):
    return hdr(0x08, 0x03, WRA, ta, BC, seq) + src + snap(0x0800, bytes(28))

def null_to_ds(src, bssid, seq): return hdr(0x48, 0x01, bssid, src, bssid, seq)

def deauth(src, dst, bssid, seq): return hdr(0xc0, 0x00, dst, src, bssid, seq) + struct.pack("<H", 7)

# Public action frame (category 4)
def action(src, dst, bssid, seq): return hdr(0xd0, 0x00, dst, src, bssid, seq) + b"\x04\x00"

def assoc_req(src, bssid, seq):
    return hdr(0x00, 0x00, bssid, src, bssid, seq) + struct.pack("<HH", 0x0001, 10) + b"\x00" + bytes([len(SSID)]) + SSID

# A CAM from tx in an OCB QoS data frame; n makes each one newer than the last
def cam(tx, station, n, seq):
    body = bytes.fromhex(u.cam("x", station=station, gdt=12345 + n * 100)["pdu"])
    llc = bytes.fromhex(g.build("x", tx=tx, so=g.pv(tx, tst=0x12345678 + n * 100), body=body)["llc"])
    return hdr(0x88, 0x00, BC, tx, BC, seq) + b"\x00\x00" + llc

def cams(tx, station, dbm, start, first, n=5):
    return [(start + i * 100_000, OCB_MHZ, dbm, cam(tx, station, first + i, first + i)) for i in range(n)]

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
        # its radiotap header; then OCB frames from all of them again.  STA1, and the receiver
        # of the probe response, stay OCB stations throughout.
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
    if name == "rx_only":
        # Two ITS stations send CAMs; then forged frames from another address: a deauth and a
        # probe response to RX_ONLY, an action frame to it naming it as BSSID, a deauth to MOVER.
        # MOVER then associates to the AP itself; then both send CAMs again, louder.
        first = cams(RX_ONLY, 0x0a000037, -40, 0, 0) + cams(MOVER, 0x0a000039, -40, 50_000, 0)
        later = [(0, AP_MHZ, -20, deauth(FORGER, RX_ONLY, FORGER, 0)),
                (10_000, AP_MHZ, -20, probe_resp(FORGER, RX_ONLY, 1)),
                (20_000, AP_MHZ, -20, action(FORGER, RX_ONLY, RX_ONLY, 2)),
                (30_000, AP_MHZ, -20, deauth(FORGER, MOVER, FORGER, 3)),
                (40_000, AP_MHZ, -50, assoc_req(MOVER, AP, 0))]
        later += cams(RX_ONLY, 0x0a000037, -30, 1_000_000, 5) + cams(MOVER, 0x0a000039, -30, 1_050_000, 5)
        return [first, later]
    if name == "named_bss":
        # Each NAMED station sends CAMs; then one forged frame from FORGER names it; then CAMs again
        body = beacon(FORGER, 0)[24:]
        forged = [hdr(0x80, 0x00, BC, FORGER, NAMED[0], 0) + body,
                hdr(0x50, 0x00, NAMED_DST, FORGER, NAMED[1], 1) + body,
                hdr(0x80, 0x00, BC, FORGER, NAMED[2], 2) + struct.pack("<QHH", 1, 100, 0x0002) + b"\x00\x01x",
                hdr(0x08, 0x03, NAMED[3], FORGER, BC, 3) + NAMED_DST + snap(0x0800, bytes(28)),
                hdr(0x80, 0x00, BC, FORGER, NAMED[4], 4) + struct.pack("<QHH", 1, 100, 0x0001) +
                    b"\x00\x0eFoobarCanary%n" + b"\x01\x01\x8c",
                to_ds(FORGER, NAMED[5], 5),
                hdr(0x08, 0x00, NAMED[6], FORGER, NAMED_DST, 6) + snap(0x0800, bytes(28)),
                hdr(0x08, 0x03, NAMED_DST, FORGER, NAMED[7], 7) + NAMED_DST + snap(0x0800, bytes(28)),
                hdr(0x08, 0x03, NAMED_DST, FORGER, BC, 8) + NAMED[8] + snap(0x0800, bytes(28))]
        # The WDS frames come after the last CAMs, which would show the ITS type again
        first, later = [], []
        for i, v in enumerate(NAMED):
            first += cams(v, 0x0a000071 + i, -40, i * 20_000, 0)
            later.append(((3_000_000 if i >= 7 else 0) + i * 10_000, AP_MHZ, -20, forged[i]))
            later += cams(v, 0x0a000071 + i, -30, 1_000_000 + i * 20_000, 5)
        return [first, later]
    if name == "ocb_wds":
        # OCB_WDS sends OCB frames, then transmits four-address WDS frames, then a beacon and
        # to-DS null data.  WDS_NAMED sends OCB frames, is named as the source (addr4) of a
        # forged WDS frame, then associates to the AP.
        later = [(i * 100_000, AP_MHZ, -60, wds(i, ta=OCB_WDS)) for i in range(5)]
        later.append((600_000, AP_MHZ, -60, beacon(OCB_WDS, 20)))
        later += [(1_000_000 + i * 100_000, AP_MHZ, -50, null_to_ds(OCB_WDS, AP, 10 + i)) for i in range(3)]
        later.append((50_000, AP_MHZ, -20, wds(30, src=WDS_NAMED)))
        later.append((1_500_000, AP_MHZ, -50, assoc_req(WDS_NAMED, AP, 0)))
        return [ocb_frames(OCB_WDS, -40, 0) + ocb_frames(WDS_NAMED, -40, 25_000), later]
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
