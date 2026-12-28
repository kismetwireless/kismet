# Test pcaps for the 802.11 ad-hoc / access point conflict alert (ADHOCCONFLICT): an IBSS
# BSSID which then sends from-DS data or ESS beacons, an AP which then shows up in IBSS beacons,
# roles changing back and forth, and the frames and networks that must stay quiet.  DLT 105, no
# FCS.
# Usage: adhoc_pcaps.py <scenario> <outdir>
# Locally administered MACs and generic SSIDs only.
import struct, sys

BC = b"\xff" * 6
RATES = b"\x01\x08\x82\x84\x8b\x96\x0c\x12\x18\x24"
T0 = 1_790_000_000     # capture epoch
MS = 1000
TU = 102_400

def dev(n, kind=0x02): return bytes([kind, 0, 0, 0, (n >> 8) & 0xff, n & 0xff])
BSS = dev(0x5501)
OTHER = dev(0x5502)
STA1 = dev(0x5511, 0x06)
STA2 = dev(0x5512, 0x06)
CLIENT = dev(0x5521, 0x06)

CAP_ESS = 0x0001
CAP_IBSS = 0x0002

class Seq:
    n = 0
    @classmethod
    def next(cls):
        cls.n = (cls.n + 1) & 0xfff
        return cls.n

# Frame control flags: 0x01 to-DS, 0x02 from-DS
def hdr(fc, flags, a1, a2, a3):
    return struct.pack("<BBH", fc, flags, 0) + a1 + a2 + a3 + struct.pack("<H", Seq.next() << 4)

def ssid_ie(ssid): return b"\x00" + bytes([len(ssid)]) + ssid

def mgmt_body(t, cap, ssid):
    return struct.pack("<QHH", 50_000_000 + t, 100, cap) + ssid_ie(ssid) + RATES + b"\x03\x01\x06"

# An IBSS beacon is sent by any member station, with the network's BSSID as address 3
def beacon(t, sender, bssid, cap, ssid):
    return (t, hdr(0x80, 0, BC, sender, bssid) + mgmt_body(t, cap, ssid))

def probe_resp(t, sender, bssid, dest, cap, ssid):
    return (t, hdr(0x50, 0, dest, sender, bssid) + mgmt_body(t, cap, ssid))

PAYLOAD = b"\xaa\xaa\x03\x00\x00\x00\x08\x00" + b"\x45" + b"\x00" * 27

def from_ds(t, bssid, dest, src):
    return (t, hdr(0x08, 0x02, dest, bssid, src) + PAYLOAD)

def to_ds(t, bssid, src, dest):
    return (t, hdr(0x08, 0x01, bssid, src, dest) + PAYLOAD)

def ibss_data(t, src, dest, bssid):
    return (t, hdr(0x08, 0x00, dest, src, bssid) + PAYLOAD)

def ap_frames(start, count, ssid=b"adhoc-test-ap", ap=BSS):
    out = []
    for i in range(count):
        t = start + i * TU
        out += [beacon(t, ap, ap, CAP_ESS, ssid), from_ds(t + 5 * MS, ap, CLIENT, ap),
                to_ds(t + 7 * MS, ap, CLIENT, ap)]
    out.append(probe_resp(start + 3 * MS, ap, ap, CLIENT, CAP_ESS, ssid))
    return out

def assoc_req(t, client, bssid, cap, ssid):
    return (t, hdr(0x00, 0, bssid, client, bssid) + struct.pack("<HH", cap, 10) + ssid_ie(ssid) + RATES)

def assoc_resp(t, bssid, client, cap):
    return (t, hdr(0x10, 0, client, bssid, bssid) + struct.pack("<HHH", cap, 0, 0xc001) + RATES)

def ibss_frames(start, count, ssid=b"adhoc-test-ibss", senders=(STA1, STA2)):
    out = []
    for i in range(count):
        t = start + i * TU
        out += [beacon(t, senders[i % len(senders)], BSS, CAP_IBSS, ssid),
                ibss_data(t + 5 * MS, STA1, STA2, BSS), ibss_data(t + 7 * MS, STA2, STA1, BSS)]
    out.append(probe_resp(start + 3 * MS, STA1, BSS, CLIENT, CAP_IBSS, ssid))
    return out

# The IBSS BSSID itself sends the from-DS data, as the AP it now claims to be
def ibss_then_ap():
    return ibss_frames(0, 20, senders=(BSS,)) + \
        [from_ds(3 * 1000 * MS + i * 10 * MS, BSS, CLIENT, BSS) for i in range(20)]

def ap_then_ibss():
    return ap_frames(0, 20) + ibss_frames(3 * 1000 * MS, 20)

# Each change of role alerts: ad-hoc, AP, ad-hoc, AP
def flip():
    return ibss_frames(0, 10, senders=(BSS,)) + ap_frames(2 * 1000 * MS, 10) + \
        ibss_frames(4 * 1000 * MS, 10) + ap_frames(6 * 1000 * MS, 10)

# AP, ad-hoc, AP
def flip_twice():
    return ap_frames(0, 10) + ibss_frames(2 * 1000 * MS, 10) + ap_frames(4 * 1000 * MS, 10)

# An AP known only from its probe responses
def probe_ap_then_ibss():
    out = [probe_resp(i * 50 * MS, BSS, BSS, CLIENT, CAP_ESS, b"adhoc-test-ap") for i in range(20)]
    return out + ibss_frames(3 * 1000 * MS, 20)

# The IBSS BSSID later beacons as an ESS AP itself, with no data
def ibss_then_ess_beacon():
    return ibss_frames(0, 20) + \
        [beacon(3 * 1000 * MS + i * TU, BSS, BSS, CAP_ESS, b"adhoc-test-ap") for i in range(20)]

# (Re)association frames with the IBSS capability bit say nothing about the BSSID's role
def assoc_ibss_bit():
    out = ap_frames(0, 10)
    for i in range(10):
        t = 2 * 1000 * MS + i * 20 * MS
        out += [assoc_req(t, CLIENT, BSS, CAP_IBSS, b"adhoc-test-ap"),
                assoc_resp(t + 2 * MS, BSS, CLIENT, CAP_IBSS)]
    return out + ap_frames(3 * 1000 * MS, 10)

# A station which joined an IBSS later runs an AP with its own address
def member_then_ap():
    return ibss_frames(0, 20) + ap_frames(3 * 1000 * MS, 20, ap=STA1)

# Beacons alone: from-DS data would set the AP type on its own
def ap_beacons(start, count, ap=BSS):
    return [beacon(start + i * TU, ap, ap, CAP_ESS, b"adhoc-test-ap") for i in range(count)]

# One IBSS beacon naming the AP's BSSID, sent by another station, then the AP's own beacons
def forged_ibss_then_ap():
    return ap_beacons(0, 10) + [beacon(2 * 1000 * MS, STA1, BSS, CAP_IBSS, b"adhoc-test-ap")] + \
        ap_beacons(3 * 1000 * MS, 10)

# The forged IBSS beacon is the latest role the BSSID advertised
def ap_then_forged_ibss():
    return ap_beacons(0, 10) + [beacon(2 * 1000 * MS, STA1, BSS, CAP_IBSS, b"adhoc-test-ap")]

# A client's (re)association frames with the IBSS bit, and nothing from the AP after them
def ibss_assoc_on_ap():
    out = ap_beacons(0, 10)
    for i in range(5):
        t = 2 * 1000 * MS + i * 20 * MS
        out += [assoc_req(t, CLIENT, BSS, CAP_IBSS, b"adhoc-test-ap"),
                assoc_resp(t + 2 * MS, BSS, CLIENT, CAP_IBSS),
                (t + 4 * MS, hdr(0x20, 0, BSS, CLIENT, BSS) + struct.pack("<HH", CAP_IBSS, 10) +
                    BSS + ssid_ie(b"adhoc-test-ap") + RATES)]
    return out

# An IBSS beacon sent from the AP's address for another BSSID, then the AP's own beacons
def spoofed_source_ibss():
    return ap_beacons(0, 10) + [beacon(2 * 1000 * MS, BSS, OTHER, CAP_IBSS, b"adhoc-test-ibss")] + \
        ap_beacons(3 * 1000 * MS, 10)

# A forged IBSS beacon naming the AP, the AP's address in OCB frames (refused) and as a WDS
# transmitter, then its own beacons: the peer bit is the WDS role's and stays
def ibss_ocb_wds_then_ap():
    out = ap_beacons(0, 10) + [beacon(2 * 1000 * MS, STA1, BSS, CAP_IBSS, b"adhoc-test-ap")]
    for i in range(5):
        t = 2500 * MS + i * 20 * MS
        out += [(t, hdr(0x08, 0x00, BC, BSS, BC) + PAYLOAD),
                (t + 500 * MS, hdr(0x08, 0x03, OTHER, BSS, CLIENT) + STA2 + PAYLOAD)]
    return out + ap_beacons(4 * 1000 * MS, 10)

# One forged to/from-DS 0 data frame naming the AP's BSSID, then the AP's own beacons
def forged_data_then_ap():
    return ap_beacons(0, 10) + [ibss_data(2 * 1000 * MS, STA1, STA2, BSS)] + ap_beacons(3 * 1000 * MS, 10)

# The same, sent to the AP's address for another BSSID
def forged_data_dest_then_ap():
    return ap_beacons(0, 10) + [ibss_data(2 * 1000 * MS, STA1, BSS, OTHER)] + ap_beacons(3 * 1000 * MS, 10)

# A forged IBSS beacon naming the AP, the AP only as receiver of 4-address frames, then its own
# beacons: the peer bit is the WDS role's and stays
def ibss_wds_rx_then_ap():
    out = ap_beacons(0, 10) + [beacon(2 * 1000 * MS, STA1, BSS, CAP_IBSS, b"adhoc-test-ap")]
    out += [(3000 * MS + i * 20 * MS, hdr(0x08, 0x03, BSS, OTHER, CLIENT) + STA2 + PAYLOAD) for i in range(5)]
    return out + ap_beacons(4 * 1000 * MS, 10)

def plain_ap():
    return ap_frames(0, 40)

def plain_ibss():
    return ibss_frames(0, 40) + ibss_frames(5 * 1000 * MS, 20, senders=(BSS,))

SCENARIOS = {
    "ibss_then_ap": ibss_then_ap,
    "ap_then_ibss": ap_then_ibss,
    "flip": flip,
    "flip_twice": flip_twice,
    "probe_ap_then_ibss": probe_ap_then_ibss,
    "ibss_then_ess_beacon": ibss_then_ess_beacon,
    "assoc_ibss_bit": assoc_ibss_bit,
    "member_then_ap": member_then_ap,
    "plain_ap": plain_ap,
    "plain_ibss": plain_ibss,
    "forged_ibss_then_ap": forged_ibss_then_ap,
    "ap_then_forged_ibss": ap_then_forged_ibss,
    "ibss_assoc_on_ap": ibss_assoc_on_ap,
    "spoofed_source_ibss": spoofed_source_ibss,
    "ibss_ocb_wds_then_ap": ibss_ocb_wds_then_ap,
    "forged_data_then_ap": forged_data_then_ap,
    "forged_data_dest_then_ap": forged_data_dest_then_ap,
    "ibss_wds_rx_then_ap": ibss_wds_rx_then_ap,
}

name, outdir = sys.argv[1], sys.argv[2]
frames = sorted(SCENARIOS[name](), key=lambda f: f[0])
with open("%s/%s.pcap" % (outdir, name), "wb") as f:
    f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 105))
    for t, data in frames:
        f.write(struct.pack("<IIII", T0 + t // 1_000_000, t % 1_000_000, len(data), len(data)) + data)
print(len(frames))
