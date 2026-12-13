# Test pcaps for beacons and probe responses captured short (caplen < original length), cut on
# element boundaries and inside elements, and the uncut changes that must still alert.  Writes
# <outdir>/<scenario>.pcap and <outdir>/expect.json: per AP, the alert counts expected and the
# reference AP whose SSID and crypt fields it must end up with.
# Usage: cut_pcaps.py <scenario> <outdir>
# Locally administered 02:00:5e MACs and generic SSIDs only.
import json, struct, sys, zlib

T0 = 1_790_000_000
BC = b"\xff" * 6
CLIENT = bytes.fromhex("02005e3f0001")

def ie(tag, body): return bytes([tag, len(body)]) + body

def ap(group, n): return bytes([0x02, 0x00, 0x5e, group, 0x00, n])

def mac(b): return b.hex(":")

SSID = ie(0, b"cutnet")
RATES = ie(1, b"\x82\x84\x8b\x96")
DS = ie(3, b"\x06")
def country(cc): return ie(7, cc + b" " + bytes([1, 11, 30]))
# WPA2-PSK CCMP, MFP capable
RSN = ie(48, struct.pack("<H", 1) + bytes([0, 0x0f, 0xac, 4]) + struct.pack("<H", 1) +
         bytes([0, 0x0f, 0xac, 4]) + struct.pack("<H", 1) + bytes([0, 0x0f, 0xac, 2]) +
         struct.pack("<H", 0x0080))
# WPA2 TKIP+CCMP for a WPA+WPA2 AP, and its WPA1 element
RSN_MIXED = ie(48, struct.pack("<H", 1) + bytes([0, 0x0f, 0xac, 2]) + struct.pack("<H", 2) +
               bytes([0, 0x0f, 0xac, 4, 0, 0x0f, 0xac, 2]) + struct.pack("<H", 1) +
               bytes([0, 0x0f, 0xac, 2]) + b"\0\0")
WPA1 = ie(221, bytes([0, 0x50, 0xf2, 1]) + struct.pack("<H", 1) + bytes([0, 0x50, 0xf2, 2]) +
          struct.pack("<H", 1) + bytes([0, 0x50, 0xf2, 2]) + struct.pack("<H", 1) + bytes([0, 0x50, 0xf2, 2]))
# WPS version 1.0, configured
WPS = ie(221, bytes([0x00, 0x50, 0xf2, 0x04]) + bytes([0x10, 0x4a, 0x00, 0x01, 0x10,
                                                      0x10, 0x44, 0x00, 0x01, 0x02]))

def tags(cc=b"US", rsn=RSN, extra=b""):
    return SSID + RATES + DS + (country(cc) if cc else b"") + (rsn or b"") + WPS + extra

def mgmt(subtype, da, bssid, seq, src=None):
    return bytes([subtype << 4, 0]) + b"\x00\x00" + da + (src or bssid) + bssid + struct.pack("<H", seq << 4)

def frame(subtype, bssid, seq, body_tags, privacy=True):
    da = BC if subtype == 8 else CLIENT
    return mgmt(subtype, da, bssid, seq) + struct.pack("<QHH", seq, 100, 0x0411 if privacy else 0x0401) + body_tags

# Element boundaries of a frame: 36 (fixed fields), then the end of each element
def bounds(fr):
    out, off = [], 36
    while off < len(fr):
        out.append(off)
        off += 2 + fr[off + 1]
    out.append(len(fr))
    return out

def radiotap_fcs(p):
    return struct.pack("<BBHIB", 0, 0, 9, 0x2, 0x10) + p + struct.pack("<I", zlib.crc32(p) & 0xffffffff)

# Radiotap still flagging an FCS that was chopped from the file (editcap -C 4 without -L)
def radiotap_fcs_chopped(p):
    return struct.pack("<BBHIB", 0, 0, 9, 0x2, 0x10) + p

# Elements filling exactly n bytes: vendor elements, and a short reserved one to finish
def padding(n):
    out = b""
    while n > 0:
        t = min(n, 257)
        if n - t == 1:
            t -= 1
        out += ie(221, bytes([0x00, 0x11, 0x22, 0x01]) + b"\0" * (t - 6)) if t >= 6 else ie(199, b"\0" * (t - 2))
        n -= t
    return out

class Pcap:
    def __init__(self, dlt=105):
        self.dlt, self.recs, self.t = dlt, [], 0
    def add(self, fr, cut=None, orig=None):
        c = fr if cut is None else fr[:cut]
        self.recs.append(struct.pack("<IIII", T0 + self.t, 0, len(c), orig or len(fr)) + c)
        self.t += 1
    def write(self, path):
        with open(path, "wb") as f:
            f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, self.dlt))
            for r in self.recs:
                f.write(r)

expect = {}
def want(bssid, ref=None, ssids=1, ssidmap=None, **alerts):
    e = {"alerts": {h: alerts.get(h.lower(), 0) for h in ("CRYPTODROP", "ADVCRYPTCHANGE", "DOT11D")},
         "ssids": ssids}
    if ref is not None:
        e["ref"] = mac(ref)
    if ssidmap is not None:
        e["map"] = ssidmap
    if "removed" in alerts:
        e["removed"] = alerts["removed"]
    expect[mac(bssid)] = e

# Each AP: a complete frame, the same frame cut at `cut` bytes, and (unless last) a complete one
def cut_series(pc, sub, group, last_cut, wrap=lambda p: p, hdr=0):
    ref = ap(group, 0xff)
    pc.add(wrap(frame(sub, ref, 1, tags())))
    smap = "adv" if sub == 8 else "resp"
    want(ref, ssidmap=smap)
    full = frame(sub, ref, 1, tags())
    cuts = [(b, "b") for b in bounds(full)] + [(bounds(full)[4] + 7, "m"), (bounds(full)[5] + 7, "m")]
    for i, (c, kind) in enumerate(cuts):
        bssid = ap(group, i)
        pc.add(wrap(frame(sub, bssid, 1, tags())))
        pc.add(wrap(frame(sub, bssid, 2, tags())), hdr + c)
        if not last_cut:
            pc.add(wrap(frame(sub, bssid, 3, tags())))
        want(bssid, ref=ref, ssidmap=smap)

def scenario(sc):
    pc = Pcap()

    if sc == "beacon_cuts":
        cut_series(pc, 8, 0x30, False)
    elif sc == "proberesp_cuts":
        cut_series(pc, 5, 0x40, False)
    elif sc == "beacon_cut_last":
        cut_series(pc, 8, 0x50, True)
    elif sc == "proberesp_cut_last":
        cut_series(pc, 5, 0x60, True)
    elif sc == "radiotap_fcs":
        # The FCS is stripped from complete frames; that's no cut, so a real drop still alerts
        pc = Pcap(127)
        cut_series(pc, 8, 0x70, False, radiotap_fcs, 9)
        drop = ap(0x71, 1)
        pc.add(radiotap_fcs(frame(8, drop, 1, tags())))
        pc.add(radiotap_fcs(frame(8, drop, 2, tags(rsn=None), privacy=False)))
        want(drop, cryptodrop=1)
    elif sc == "first_seen_cut":
        # Seen first through cut frames, then complete ones
        ref = ap(0x31, 0xff)
        pc.add(frame(8, ref, 1, tags()))
        want(ref)
        for i, c in enumerate(bounds(frame(8, ref, 1, tags()))[1:5]):
            bssid = ap(0x31, i)
            pc.add(frame(8, bssid, 1, tags()), c)
            pc.add(frame(8, bssid, 2, tags()))
            want(bssid, ref=ref)
        # Only ever cut: the record is still made, with no alert
        only = ap(0x31, 0x10)
        pc.add(frame(8, only, 1, tags()), 53)
        pc.add(frame(8, only, 2, tags()), 53)
        want(only)
    elif sc == "mixed_cut":
        # WPA+WPA2 AP cut between its RSN and WPA1 elements
        bssid = ap(0x32, 1)
        full = frame(8, bssid, 1, tags(rsn=RSN_MIXED, extra=WPA1))
        cut = len(full) - len(WPA1)
        pc.add(full)
        pc.add(frame(8, bssid, 2, tags(rsn=RSN_MIXED, extra=WPA1)), cut)
        pc.add(frame(8, bssid, 3, tags(rsn=RSN_MIXED, extra=WPA1)))
        ref = ap(0x32, 0xff)
        pc.add(frame(8, ref, 1, tags(rsn=RSN_MIXED, extra=WPA1)))
        want(ref)
        want(bssid, ref=ref)
    elif sc == "mixed_drop":
        # A WPA+WPA2 AP really dropping WPA1; the alert has to say what changed
        bssid = ap(0x33, 1)
        pc.add(frame(8, bssid, 1, tags(rsn=RSN_MIXED, extra=WPA1)))
        pc.add(frame(8, bssid, 2, tags(rsn=RSN_MIXED)))
        want(bssid, advcryptchange=1, removed="WPA1")
    elif sc == "uncut_changes":
        # Complete frames: RSN removed, country changed, country removed
        drop = ap(0x34, 1)
        pc.add(frame(8, drop, 1, tags()))
        pc.add(frame(8, drop, 2, tags(rsn=None), privacy=False))
        want(drop, cryptodrop=1)
        cc = ap(0x34, 2)
        pc.add(frame(8, cc, 1, tags()))
        pc.add(frame(8, cc, 2, tags(cc=b"CA")))
        want(cc, dot11d=1)
        gone = ap(0x34, 3)
        pc.add(frame(8, gone, 1, tags()))
        pc.add(frame(8, gone, 2, tags(cc=None)))
        want(gone, dot11d=1)
    elif sc == "cut_country_present":
        # The cut frame still carries the whole country element, which changed
        bssid = ap(0x35, 1)
        pc.add(frame(8, bssid, 1, tags()))
        full = frame(8, bssid, 2, tags(cc=b"CA"))
        pc.add(full, bounds(full)[4])
        want(bssid, dot11d=1)
    elif sc == "mbssid_cut":
        # A transmitter whose RSN, inherited by the hosted BSS, follows the multiple BSSID
        # element; cut between them, neither BSS may lose its encryption
        prof = b"\x53\x02\x11\x04" + ie(0, b"cuthosted") + b"\x55\x03\x01\x01\x00"
        mb = ie(71, b"\x02" + b"\x00" + bytes([len(prof)]) + prof)
        bt = SSID + RATES + DS + country(b"US") + mb + RSN + WPS
        # Hosted BSSIDs are the transmitter's with the low 2 bits plus index 1
        ref = ap(0x36, 0x20)
        pc.add(frame(8, ref, 1, bt))
        want(ref)
        want(ap(0x36, 0x21))
        tx = ap(0x36, 0x10)
        full = frame(8, tx, 1, bt)
        pc.add(full)
        pc.add(frame(8, tx, 2, bt), len(full) - len(RSN) - len(WPS))
        pc.add(frame(8, tx, 3, bt))
        want(tx, ref=ref)
        want(ap(0x36, 0x11), ref=ap(0x36, 0x21))
    elif sc == "oversize_twin":
        # An open twin padded past the helpers' 8192 byte capture, captured to an element
        # boundary: too long to be a cut management frame, so it counts as complete and alerts
        bssid = ap(0x37, 1)
        for s in range(1, 4):
            pc.add(frame(8, bssid, s, tags()))
        head = frame(8, bssid, 4, tags(rsn=None), privacy=False)
        twin = head + padding(8192 - len(head)) + padding(600)
        for s in range(4, 7):
            pc.add(twin[:22] + struct.pack("<H", s << 4) + twin[24:], 8192)
        want(bssid, cryptodrop=1)
    elif sc == "fcs_chopped":
        # Every frame 4 bytes short of its original length (an FCS chopped from the file): no
        # cut, so the changes alert as on complete frames
        pc = Pcap(127)
        def add(fr):
            w = radiotap_fcs_chopped(fr)
            pc.add(w, orig=len(w) + 4)
        drop = ap(0x38, 1)
        add(frame(8, drop, 1, tags()))
        add(frame(8, drop, 2, tags(rsn=None), privacy=False))
        want(drop, cryptodrop=1)
        cc = ap(0x38, 2)
        add(frame(8, cc, 1, tags()))
        add(frame(8, cc, 2, tags(cc=b"CA")))
        want(cc, dot11d=1)
        wpa = ap(0x38, 3)
        add(frame(8, wpa, 1, tags(rsn=RSN_MIXED, extra=WPA1 + WPS)))
        add(frame(8, wpa, 2, tags(rsn=RSN_MIXED, extra=WPS)))
        want(wpa, advcryptchange=1, removed="WPA1")
    elif sc == "cut_then_drop":
        # Seen first cut after its RSN element, then complete and open: the encryption the cut
        # frame showed is gone, which alerts
        drop = ap(0x39, 1)
        full = frame(8, drop, 1, tags())
        pc.add(full, bounds(full)[5])
        pc.add(frame(8, drop, 2, tags(rsn=None), privacy=False))
        want(drop, cryptodrop=1)
        # Cut before its WPA1 element, then complete: only adds encryption, no alert
        ref = ap(0x39, 0xff)
        pc.add(frame(8, ref, 1, tags(rsn=RSN_MIXED, extra=WPA1)))
        want(ref)
        more = ap(0x39, 2)
        full = frame(8, more, 1, tags(rsn=RSN_MIXED, extra=WPA1))
        pc.add(full, len(full) - len(WPA1))
        pc.add(frame(8, more, 2, tags(rsn=RSN_MIXED, extra=WPA1)))
        want(more, ref=ref)
    elif sc == "cut_prefix":
        # Cut before its WPA1 element, then complete with exactly the elements the cut kept (the
        # same tag checksum), then a change: the complete frames must not skip the parse
        ref = ap(0x3a, 0xff)
        pc.add(frame(8, ref, 1, tags(rsn=RSN_MIXED, extra=WPA1)))
        want(ref)
        for n, last, alert in ((1, tags(rsn=RSN_MIXED, extra=WPA1), "advcryptchange"),
                               (2, tags(rsn=None), "cryptodrop")):
            bssid = ap(0x3a, n)
            full = frame(8, bssid, 1, tags(rsn=RSN_MIXED, extra=WPA1))
            pc.add(full, len(full) - len(WPA1))
            pc.add(frame(8, bssid, 2, tags(rsn=RSN_MIXED)))
            pc.add(frame(8, bssid, 3, last, privacy=alert != "cryptodrop"))
            want(bssid, ref=ref if n == 1 else None, **{alert: 1})
    else:
        raise SystemExit("unknown scenario " + sc)
    return pc

if __name__ == "__main__":
    sc, out = sys.argv[1], sys.argv[2]
    scenario(sc).write("%s/%s.pcap" % (out, sc))
    with open(out + "/expect.json", "w") as f:
        json.dump(expect, f, indent=1, sort_keys=True)
