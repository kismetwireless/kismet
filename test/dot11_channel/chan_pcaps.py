# Test pcaps (radiotap, DLT 127) for the channel of Wi-Fi devices that change frequency.  The
# second pcap of a scenario is replayed after the first (run.sh throttles it).
# Usage: chan_pcaps.py <scenario> <outdir>
# Locally administered MACs and generic SSIDs only.
import struct, sys

def mac(s): return bytes.fromhex(s.replace(":", ""))
BC = mac("ff:ff:ff:ff:ff:ff")
AP = mac("02:00:00:00:49:01")       # beacons without a DS Parameter Set
AP_DS = mac("02:00:00:00:49:02")    # beacons with a DS Parameter Set, and its own data
CL = mac("06:00:00:00:49:03")       # a client's to-DS data
CL_AP = mac("02:00:00:00:49:04")    # the BSSID the client sends to
OCB = mac("02:00:00:00:49:05")      # an OCB station
FORGER = mac("06:00:00:00:49:06")   # sends to-DS data naming OCB as its BSSID
AP_FROM = mac("02:00:00:00:49:07")  # seen only in from-DS data bridged for another address
WIRED = mac("06:00:00:00:49:08")    # the source address of that data
CL_DUP = mac("06:00:00:00:49:09")   # a client heard by two sources on neighbouring channels
T0 = 1_790_000_000
SSID = b"chan-test"
RATES = b"\x01\x08\x8c\x12\x98\x24\xb0\x48\x60\x6c"

# Radiotap: channel (OFDM on 2.4 or 5 GHz, half rate for 10 MHz ITS) and dBm antenna signal
def radiotap(mhz, dbm):
    flags = 0x0040 | (0x0080 if mhz < 3000 else 0x0100) | (0x4000 if mhz >= 5850 else 0)
    return struct.pack("<BBHI", 0, 0, 13, (1 << 3) | (1 << 5)) + struct.pack("<HHb", mhz, flags, dbm)

def hdr(fc0, fc1, a1, a2, a3, seq):
    return struct.pack("<BBH", fc0, fc1, 0) + a1 + a2 + a3 + struct.pack("<H", (seq & 0xfff) << 4)

def snap(ethertype, body): return b"\xaa\xaa\x03\x00\x00\x00" + struct.pack(">H", ethertype) + body

def beacon(src, seq, ds=None):
    ies = b"\x00" + bytes([len(SSID)]) + SSID + RATES
    if ds is not None:
        ies += bytes([3, 1, ds])
    return hdr(0x80, 0x00, BC, src, src, seq) + struct.pack("<QHH", 50_000 + seq * 102_400, 100, 0x0001) + ies

# From-DS data the AP sends; address 3 (the source) is the AP itself unless sa is given
def from_ds(ap, seq, sa=None): return hdr(0x08, 0x02, BC, ap, sa or ap, seq) + snap(0x0800, bytes(28))

def to_ds(src, bssid, seq): return hdr(0x08, 0x01, bssid, src, bssid, seq) + snap(0x0800, bytes(28))

# GeoNetworking single-hop broadcast in an OCB QoS data frame (wildcard BSSID)
GN = b"\x11\x00\x1a\x01" + b"\x20\x50\x02\x00\x00\x04\x01\x00" + bytes(28) + b"\x00\x00\x00\x00"
def ocb_data(src, seq): return hdr(0x88, 0x00, BC, src, BC, seq) + b"\x00\x00" + snap(0x8947, GN)

def every(n, step, mhz, make, start=0, dbm=-50):
    return [(start + i * step, mhz, dbm, make(i)) for i in range(n)]

def build(name):
    if name == "ap_move":
        # A 5 GHz AP without a DS Parameter Set moves from 36 to 40 (DFS / ACS)
        return [every(20, 102_400, 5180, lambda i: beacon(AP, i)),
                every(20, 102_400, 5200, lambda i: beacon(AP, 100 + i))]
    if name == "ocb_move":
        # An OCB station on 172, then on the 5.9 GHz control channel 180
        return [every(20, 100_000, 5860, lambda i: ocb_data(OCB, i)),
                every(20, 100_000, 5900, lambda i: ocb_data(OCB, 100 + i))]
    if name == "ds_leak":
        # Beacons naming channel 1 on 2412 MHz, and the AP's own data leaking onto 2437 MHz
        # (channel 6); the data comes last
        f = every(20, 102_400, 2412, lambda i: beacon(AP_DS, i, ds=1))
        f += every(20, 102_400, 2437, lambda i: from_ds(AP_DS, 200 + i), start=50_000)
        return [f, every(10, 100_000, 2437, lambda i: from_ds(AP_DS, 400 + i))]
    if name == "ds_move":
        # As ds_leak, then the AP moves to channel 6 and its beacons name it
        f = every(20, 102_400, 2412, lambda i: beacon(AP_DS, i, ds=1))
        f += every(20, 102_400, 2437, lambda i: from_ds(AP_DS, 200 + i), start=50_000)
        return [f, every(10, 102_400, 2437, lambda i: beacon(AP_DS, 400 + i, ds=6))]
    if name == "ds_leak_first":
        # As ds_leak, but the first beacon is a copy leaked onto 2437 MHz
        f = [(0, 2437, -70, beacon(AP_DS, 0, ds=1))]
        f += every(20, 102_400, 2412, lambda i: beacon(AP_DS, 1 + i, ds=1), start=10_000)
        f += every(20, 102_400, 2437, lambda i: from_ds(AP_DS, 200 + i), start=50_000)
        return [f, every(10, 100_000, 2437, lambda i: from_ds(AP_DS, 400 + i))]
    if name == "from_ds_move":
        # An AP seen only through data it bridges from a wired address, on 36 then on 40
        return [every(20, 100_000, 5180, lambda i: from_ds(AP_FROM, i, sa=WIRED)),
                every(20, 100_000, 5200, lambda i: from_ds(AP_FROM, 100 + i, sa=WIRED))]
    if name == "dupe_move":
        # One source hears a client's frames leaking onto 2442 MHz (channel 7) and reports them
        # first; a second source on 2437 MHz delivers the same frames as duplicates, then the
        # client's later frames only it hears
        frames = [to_ds(CL_DUP, CL_AP, i) for i in range(20)]
        leaked = [(i * 10_000, 2442, -80, p) for i, p in enumerate(frames)]
        real = [(i * 10_000, 2437, -40, p) for i, p in enumerate(frames)]
        real += every(10, 10_000, 2437, lambda i: to_ds(CL_DUP, CL_AP, 100 + i), start=300_000, dbm=-40)
        return [leaked, real]
    if name == "client_move":
        # A client's to-DS data on 36, then on 149
        return [every(20, 100_000, 5180, lambda i: to_ds(CL, CL_AP, i)),
                every(20, 100_000, 5745, lambda i: to_ds(CL, CL_AP, 100 + i))]
    if name == "named_ocb":
        # An OCB station on 180, then to-DS data from another station on 36 naming it as BSSID
        return [every(20, 100_000, 5900, lambda i: ocb_data(OCB, i)),
                every(20, 100_000, 5180, lambda i: to_ds(FORGER, OCB, i), dbm=-20)]
    raise SystemExit("unknown scenario " + name)

name, outdir = sys.argv[1], sys.argv[2]
for n, frames in enumerate(build(name)):
    frames = sorted(frames, key=lambda x: x[0])
    with open("%s/%s-%d.pcap" % (outdir, name, n), "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 127))
        for t, mhz, dbm, p in frames:
            p = radiotap(mhz, dbm) + p
            f.write(struct.pack("<IIII", T0 + n * 10 + t // 1_000_000, t % 1_000_000, len(p), len(p)) + p)
    print("%s-%d: %d frames" % (name, n, len(frames)))
