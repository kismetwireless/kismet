# Test pcaps (DLT 105) of data frames with and without the +HTC (Order) bit.  In QoS data and QoS
# null frames Order adds a 4 byte HT Control field after the QoS Control field; non-QoS data
# frames never carry one.  Two WPA2 handshakes (QoS data with and without Order), DHCP discovers
# with a hostname from 3 and 4 address frames with and without Order and from a non-QoS frame
# with Order, protected frames, a QoS null and an EAP identity frame.
# Usage: htc_pcaps.py frames|sweep <outdir>; writes <outdir>/<name>.pcap and, for "frames",
# <outdir>/expect.json: per sequence number the frame length, its header length and whether
# hidedata keeps it whole.  "sweep" is every frame cut at every captured length, original length
# kept.  Prints the frame count.  Synthetic addresses and names only.
import json, struct, sys

def mac(s): return bytes.fromhex(s.replace(":", ""))
BC = b"\xff" * 6
AP = mac("02:00:00:48:54:01")
WDS_TA = mac("02:00:00:48:54:02")
WDS_RA = mac("02:00:00:48:54:03")
STA = {n: mac("06:00:00:48:54:%02x" % n) for n in range(1, 8)}
# HE variant HT Control with an operating mode A-Control
HTC = b"\xc7\x00\x00\x00"
QOS_TID7 = b"\x07\x00"
LLC_EAPOL = b"\xaa\xaa\x03\x00\x00\x00\x88\x8e"
LLC_IPV4 = b"\xaa\xaa\x03\x00\x00\x00\x08\x00"
T0 = 1_790_000_000

def ie(eid, body): return bytes([eid, len(body)]) + body

RSN = ie(48, b"\x01\x00\x00\x0f\xac\x04\x01\x00\x00\x0f\xac\x04\x01\x00\x00\x0f\xac\x02\x00\x00")

def data_hdr(subtype, ds, a1, a2, a3, seq, a4=None, order=False, protected=False):
    """subtype 0 data, 8 QoS data, 12 QoS null; ds 1 to-DS, 2 from-DS, 3 both"""
    flags = ds | (0x40 if protected else 0) | (0x80 if order else 0)
    h = struct.pack("<BBH", 0x08 | (subtype << 4), flags, 0x002c) + a1 + a2 + a3 + \
        struct.pack("<H", (seq & 0xfff) << 4)
    if a4 is not None:
        h += a4
    if subtype & 0x08:
        h += QOS_TID7
        if order:
            h += HTC
    return h

def eapol_key(key_info, replay, nonce, key_data=b""):
    # 802.1X version 2, EAPOL-Key, RSN key descriptor
    body = (struct.pack(">BHH", 2, key_info, 16) + struct.pack(">Q", replay) + nonce +
            bytes(16 + 8 + 8) + bytes(range(16)) + struct.pack(">H", len(key_data)) + key_data)
    return LLC_EAPOL + struct.pack(">BBH", 2, 3, len(body)) + body

def handshake(sta, seq, order):
    anonce = bytes(range(0x20, 0x40))
    snonce = bytes(range(0x40, 0x60))
    # key info: HMAC-SHA1/AES, pairwise; M1 ack, M2 mic, M3 install ack mic secure, M4 mic secure
    return [
        (data_hdr(8, 2, sta, AP, AP, seq, order=order) + eapol_key(0x008a, 1, anonce), True),
        (data_hdr(8, 1, AP, sta, AP, seq + 1, order=order) + eapol_key(0x010a, 1, snonce, RSN), True),
        (data_hdr(8, 2, sta, AP, AP, seq + 2, order=order) + eapol_key(0x13ca, 2, anonce, RSN), True),
        (data_hdr(8, 1, AP, sta, AP, seq + 3, order=order) + eapol_key(0x030a, 2, bytes(32)), True),
    ]

def dhcp_discover(sta, hostname):
    opts = b"\x63\x82\x53\x63" + ie(53, b"\x01") + ie(12, hostname) + b"\xff"
    bootp = struct.pack(">BBBBIHH", 1, 1, 6, 0, 0x4854_0001, 0, 0x8000) + bytes(16) + \
        sta + bytes(10) + bytes(64 + 128) + opts
    udp = struct.pack(">HHHH", 68, 67, 8 + len(bootp), 0) + bootp
    ip = struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0) + bytes(4) + BC[:4]
    return LLC_IPV4 + ip + udp

def ccmp_body(pn):
    # PN0 PN1, reserved, key id 0 with ExtIV, PN2-5, then ciphertext and MIC
    return struct.pack("<BBBB", pn & 0xff, (pn >> 8) & 0xff, 0, 0x20) + bytes(4) + \
        bytes(range(0x80, 0xa0)) + bytes(8)

def frames():
    f = [(struct.pack("<BBH", 0x80, 0, 0) + BC + AP + AP + struct.pack("<H", 1 << 4) +
          struct.pack("<QHH", 0x1000000, 100, 0x0011) + ie(0, b"kt-data-htc") +
          ie(1, b"\x8c\x12\x98\x24\xb0\x48\x60\x6c") + ie(3, b"\x06") + RSN, False)]
    f += handshake(STA[1], 10, True)
    f += handshake(STA[2], 20, False)
    f.append((data_hdr(8, 1, AP, STA[3], BC, 30, order=True) + dhcp_discover(STA[3], b"kt-htc-qos-order"), False))
    f.append((data_hdr(8, 1, AP, STA[4], BC, 31) + dhcp_discover(STA[4], b"kt-htc-qos"), False))
    # Order on a non-QoS data frame is the old StrictlyOrdered class, with no HT Control
    f.append((data_hdr(0, 1, AP, STA[5], BC, 32, order=True) + dhcp_discover(STA[5], b"kt-htc-legacy-order"), False))
    f.append((data_hdr(8, 3, WDS_RA, WDS_TA, BC, 33, a4=STA[6], order=True) +
              dhcp_discover(STA[6], b"kt-htc-wds-order"), False))
    f.append((data_hdr(8, 3, WDS_RA, WDS_TA, BC, 34, a4=STA[7]) + dhcp_discover(STA[7], b"kt-htc-wds"), False))
    f.append((data_hdr(8, 1, AP, STA[3], AP, 35, order=True, protected=True) + ccmp_body(1), False))
    f.append((data_hdr(8, 3, WDS_RA, WDS_TA, AP, 36, a4=STA[6], order=True, protected=True) + ccmp_body(2), False))
    f.append((data_hdr(12, 1, AP, STA[1], AP, 37, order=True), False))
    # EAP identity response: EAPOL but not a key, so hidedata cuts it
    f.append((data_hdr(8, 1, AP, STA[3], AP, 38, order=True) + LLC_EAPOL +
              struct.pack(">BBH", 2, 0, 13) + b"\x02\x01\x00\x0d\x01kt-user0", False))
    return f

def header_len(p):
    fc0, flags = p[0], p[1]
    n = 24 + (6 if flags & 0x03 == 0x03 else 0)
    if (fc0 >> 2) & 0x03 == 2 and fc0 & 0x80:
        n += 2 + (4 if flags & 0x80 else 0)
    return n

name, outdir = sys.argv[1], sys.argv[2]
fl = frames()
if name == "frames":
    out = [(p, len(p)) for p, _ in fl]
    expect = {}
    for p, keep in fl:
        if (p[0] >> 2) & 0x03 == 2:
            seq = struct.unpack("<H", p[22:24])[0] >> 4
            expect[seq] = {"len": len(p), "hdr": header_len(p), "keep": keep}
    with open("%s/expect.json" % outdir, "w") as f:
        json.dump(expect, f)
elif name == "sweep":
    out = [(p[:n], len(p)) for p, _ in fl for n in range(len(p) + 1)]
else:
    raise SystemExit("unknown capture " + name)

with open("%s/%s.pcap" % (outdir, name), "wb") as f:
    f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 105))
    for i, (p, orig) in enumerate(out):
        f.write(struct.pack("<IIII", T0 + i // 1000, (i % 1000) * 1000, len(p), orig) + p)
print(len(out))
