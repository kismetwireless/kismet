# Test pcaps (DLT 105) for the RTLWIFIP2P alert (CVE-2019-17666): Wi-Fi Direct beacons and probe
# requests with P2P IEs, normal ones and ones whose Notice of Absence attribute lists more
# descriptors than rtlwifi's two-entry arrays.  Usage: p2p_pcaps.py <scenario> <outdir>
# Prints the frame count.  Synthetic addresses and names only.
import struct, sys

def mac(s): return bytes.fromhex(s.replace(":", ""))
BC = mac("ff:ff:ff:ff:ff:ff")
GO = mac("02:00:00:00:9a:01")
PHONE = mac("02:00:00:00:9a:02")
SSID = b"DIRECT-kt-p2ptest"
RATES = b"\x01\x08\x8c\x12\x98\x24\xb0\x48\x60\x6c"
T0 = 1_790_000_000

def attr(aid, body, declared=None):
    return struct.pack("<BH", aid, len(body) if declared is None else declared) + body

def p2p_ie(attrs):
    body = b"\x50\x6f\x9a\x09" + attrs
    assert len(body) <= 255
    return b"\xdd" + bytes([len(body)]) + body

CAPABILITY = attr(2, b"\x25\x00")
DEVICE_ID = attr(3, GO)
LISTEN_CHAN = attr(6, b"XX\x04\x51\x06")
# Device Info longer than any NoA threshold, to show only attribute 12 is judged
DEVICE_INFO = attr(13, PHONE + b"\x01\x88" + b"\x00\x0a\x00\x50\xf2\x04\x00\x05" + b"\x00" +
                   b"\x10\x11\x00\x19" + b"kismet-p2p-test-device-01")

def noa_body(descriptors, extra=b""):
    # index, CTWindow/OppPS, then count, duration, interval, start (13 bytes each)
    d = b"".join(struct.pack("<BIII", 255, 51200, 102400, 1000 * i) for i in range(descriptors))
    return b"\x01\x8a" + d + extra

def noa(descriptors): return attr(12, noa_body(descriptors))

def ie(eid, body): return bytes([eid, len(body)]) + body

def beacon(seq, p2p_attrs, after=b""):
    hdr = struct.pack("<BBH", 0x80, 0, 0) + BC + GO + GO + struct.pack("<H", (seq & 0xfff) << 4)
    fixed = struct.pack("<QHH", 1_000_000 + seq * 102400, 100, 0x0431)
    ies = b"\x00" + bytes([len(SSID)]) + SSID + RATES + b"\x03\x01\x06" + p2p_ie(p2p_attrs) + after
    return hdr + fixed + ies

def probe_req(seq, p2p_attrs=None):
    hdr = struct.pack("<BBH", 0x40, 0, 0) + BC + PHONE + BC + struct.pack("<H", (seq & 0xfff) << 4)
    ies = b"\x00\x07DIRECT-" + RATES + p2p_ie(p2p_attrs or CAPABILITY + LISTEN_CHAN + DEVICE_INFO)
    return hdr + ies

GO_ATTRS = CAPABILITY + DEVICE_ID

def build(name):
    if name == "normal":
        # NoA with zero, one and two descriptors, Device Info attributes, a lone P2P OUI type
        return [beacon(0, GO_ATTRS), beacon(1, GO_ATTRS + noa(0)), beacon(2, GO_ATTRS + noa(1)),
                beacon(3, GO_ATTRS + noa(2)), beacon(4, GO_ATTRS + noa(2) + DEVICE_INFO),
                beacon(5, b""), probe_req(6), probe_req(7)]
    if name == "noa3":
        return [beacon(0, GO_ATTRS), beacon(1, GO_ATTRS + noa(3))]
    if name == "noamax":
        return [beacon(0, GO_ATTRS + noa(17))]
    # rtlwifi walks the attributes of the first P2P IE through the end of the frame, checking
    # each against the low byte of its length and skipping the full 16-bit length
    if name == "noaend":
        # length claims three descriptors, the frame ends after the fixed fields: rtlwifi stops
        return [beacon(0, GO_ATTRS + attr(12, noa_body(0), declared=2 + 3 * 13))]
    if name == "noacut":
        # the same NoA cut at the IE end, with more IEs after it for rtlwifi to read
        return [beacon(0, GO_ATTRS + attr(12, noa_body(0), declared=2 + 3 * 13),
                       ie(50, b"\x0c\x12\x18\x60") + ie(221, b"\x00\x11\x22\x01" + bytes(40)))]
    if name == "noatrail":
        # oversized NoA followed by a truncated attribute
        return [beacon(0, GO_ATTRS + noa(3) + attr(13, b"\x02", declared=40))]
    if name == "crossa":
        # the walk leaves the P2P IE and reads EID 12 (EDCA) as a NoA attribute
        return [beacon(0, GO_ATTRS, ie(12, b"\x00" + bytes(40)) + ie(50, b"\x0c\x12\x18\x60"))]
    if name == "crossb":
        # the last attribute runs into the next vendor IE, which holds the NoA
        return [beacon(0, GO_ATTRS + attr(13, b"", declared=6), ie(221, b"\x00\x11\x22\x01" + noa(3)))]
    if name == "crossc":
        # a 0x0101 length passes the low-byte check and skips into a later IE
        return [beacon(0, GO_ATTRS + attr(13, b"", declared=0x0101),
                       ie(221, b"\x00\x11\x22" + bytes(247)) + ie(221, b"\x00\x11\x22" + noa(3)))]
    if name == "corrupt":
        # oversized NoA, then a truncated IE that makes Kismet's IE parse give up
        return [beacon(0, GO_ATTRS + noa(3), b"\x30\x40\x01")]
    # Kismet dissects a beacon's IEs only when their checksum changes, and the checksum leaves
    # out the TIM length and body and the QBSS body: a benign beacon, then one whose last P2P
    # attribute runs into a NoA hidden there
    if name == "tim":
        reach = attr(13, b"", declared=2)
        return [beacon(0, GO_ATTRS + reach, ie(5, b"\x00\x01\x00\x00")),
                beacon(1, GO_ATTRS + reach, ie(5, noa(3)))]
    if name == "qbss":
        reach = attr(13, b"", declared=2)
        return [beacon(0, GO_ATTRS + reach, ie(11, bytes(len(noa(3))))),
                beacon(1, GO_ATTRS + reach, ie(11, noa(3)))]
    if name == "probereq":
        return [probe_req(0, CAPABILITY + noa(3))]
    if name == "noaodd":
        # 30 bytes: two descriptors plus junk; rtlwifi rejects the length and nothing overflows
        return [beacon(0, GO_ATTRS + attr(12, noa_body(2, b"\x00\x00")))]
    raise SystemExit("unknown scenario " + name)

name, outdir = sys.argv[1], sys.argv[2]
frames = build(name)
with open("%s/%s.pcap" % (outdir, name), "wb") as f:
    f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 105))
    for i, p in enumerate(frames):
        f.write(struct.pack("<IIII", T0, i * 1000, len(p), len(p)) + p)
print(len(frames))
