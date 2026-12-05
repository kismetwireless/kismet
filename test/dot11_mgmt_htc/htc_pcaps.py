# Test pcaps (DLT 105) of management frames with and without the +HTC (Order) bit, which adds a
# 4 byte HT Control field after the 24 byte header: every management subtype between an AP and
# a client.  The "plain" and "htc" captures differ only in that field, so Kismet should report
# the same devices, SSIDs, beacon rates and alerts for both.  "sweep" is the htc frames cut at
# every captured length, original length kept.
# Usage: htc_pcaps.py plain|htc|sweep <outdir>; prints the frame count.  Synthetic addresses
# and names only.
import struct, sys

def mac(s): return bytes.fromhex(s.replace(":", ""))
AP = mac("02:00:00:4d:48:01")
STA = mac("02:00:00:4d:48:10")
# HE variant HT Control with an operating mode A-Control (4 receive streams); read as a reason
# code it would be 199, an invalid one
HTC = b"\xc7\x00\x00\x00"
T0 = 1_790_000_000

def ie(eid, body): return bytes([eid, len(body)]) + body

RATES = ie(1, b"\x8c\x12\x98\x24\xb0\x48\x60\x6c")
EXT_RATES = ie(50, b"\x0c\x12\x18\x60")
# WPA2-PSK, CCMP, MFP capable
RSN = ie(48, b"\x01\x00\x00\x0f\xac\x04\x01\x00\x00\x0f\xac\x04\x01\x00\x00\x0f\xac\x02\x80\x00")
BSS_SSID = b"kt-htc-beacon"
CAP = 0x0011
INTERVAL = 200

def hdr(fc0, a1, a2, a3, seq, htc):
    h = struct.pack("<BBH", fc0, 0x80 if htc else 0, 0x013a) + a1 + a2 + a3 + \
        struct.pack("<H", (seq & 0xfff) << 4)
    return h + (HTC if htc else b"")

def advert(fc0, dst, seq, htc):
    fixed = struct.pack("<QHH", 0x1000000 + seq * 204800, INTERVAL, CAP)
    return hdr(fc0, dst, AP, AP, seq, htc) + fixed + ie(0, BSS_SSID) + RATES + ie(3, b"\x06") + RSN

def frames(htc):
    f = []
    f.append(advert(0x80, b"\xff" * 6, 1, htc))
    f.append(hdr(0x40, AP, STA, AP, 2, htc) + ie(0, b"kt-htc-probe") + RATES + EXT_RATES)
    f.append(advert(0x50, STA, 3, htc))
    # auth: algorithm, sequence, status
    f.append(hdr(0xb0, AP, STA, AP, 4, htc) + struct.pack("<HHH", 0, 1, 0))
    f.append(hdr(0xb0, STA, AP, AP, 5, htc) + struct.pack("<HHH", 0, 2, 0))
    # association request: capability, listen interval
    f.append(hdr(0x00, AP, STA, AP, 6, htc) + struct.pack("<HH", CAP, 10) +
             ie(0, b"kt-htc-assoc") + RATES + EXT_RATES + RSN)
    # association response: capability, status, AID
    f.append(hdr(0x10, STA, AP, AP, 7, htc) + struct.pack("<HHH", CAP, 0, 0xc001) + RATES + EXT_RATES)
    # reassociation request: capability, listen interval, current AP.  Read from the 24 byte
    # offset, bytes 2-3 of the current AP address make an SSID element of 77 bytes, and the
    # vendor element is sized so that walk ends on an element boundary (old LONGSSID)
    f.append(hdr(0x20, AP, STA, AP, 8, htc) + struct.pack("<HH", CAP, 10) + AP +
             ie(0, b"kt-htc-reassoc") + RATES + ie(221, b"\x00\x11\x22\x01" + bytes(43)) +
             EXT_RATES + RSN)
    f.append(hdr(0x30, STA, AP, AP, 9, htc) + struct.pack("<HHH", CAP, 0, 0xc001) + RATES + EXT_RATES)
    # radio measurement neighbor report response listing channel 229 (BCOM11KCHAN)
    f.append(hdr(0xd0, STA, AP, AP, 10, htc) + b"\x05\x05\x01" +
             ie(52, mac("02:00:00:4d:48:02") + b"\x8f\x00\x00\x00" + b"\x51\xe5\x07"))
    # action no ack, ATIM
    f.append(hdr(0xe0, STA, AP, AP, 11, htc) + b"\x05\x05\x01")
    f.append(hdr(0x90, STA, AP, AP, 12, htc) + bytes(12))
    # disassociation 8, deauthentication 7
    f.append(hdr(0xa0, STA, AP, AP, 13, htc) + struct.pack("<H", 8))
    f.append(hdr(0xc0, STA, AP, AP, 14, htc) + struct.pack("<H", 7))
    return f

name, outdir = sys.argv[1], sys.argv[2]
if name == "plain":
    out = [(p, len(p)) for p in frames(False)]
elif name == "htc":
    out = [(p, len(p)) for p in frames(True)]
elif name == "sweep":
    out = [(p[:n], len(p)) for p in frames(True) for n in range(len(p) + 1)]
else:
    raise SystemExit("unknown capture " + name)

with open("%s/%s.pcap" % (outdir, name), "wb") as f:
    f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 105))
    for i, (p, orig) in enumerate(out):
        f.write(struct.pack("<IIII", T0 + i // 1000, (i % 1000) * 1000, len(p), orig) + p)
print(len(out))
