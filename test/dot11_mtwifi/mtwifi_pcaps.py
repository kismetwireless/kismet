# Test pcaps for the 802.11 association request checks (client capabilities taken from
# (re)association requests, and NOCLIENTMFP for a client without MFP joining a BSS that
# advertises MFP capable) and the SAEnguine single-frame checks (EAPOLSTAINVALID,
# MTWIFIACTIONLEN, MTWIFIIELEN, MTWIFIFRAG, and the BADFIXLENIE and LONGSSID extensions).
# Raw 802.11 (DLT 105) without FCS, or radiotap (DLT 127) for the FCS scenarios.  Written
# from the frame layouts in 802.11-2020, not from the published proof of concept.
# Usage: mtwifi_pcaps.py <scenario> <outdir>
# Locally administered MACs and the SSID "test-net" only.
import struct, sys

BC = b"\xff" * 6
ZERO = b"\x00" * 6
RATES = b"\x01\x08\x82\x84\x8b\x96\x0c\x12\x18\x24"
SSID = b"test-net"
T0 = 1_790_000_000     # capture epoch
MS = 1000
DLT_IEEE802_11 = 105
DLT_RADIOTAP = 127

def dev(n): return bytes([0x02, 0x00, 0x5e, 0x10, 0x00, n])
AP = dev(0x01)
AP2 = dev(0x02)
CLIENT = dev(0x10)

# RSN capabilities: MFPR bit 6, MFPC bit 7 (802.11-2020 9.4.2.24.4)
MFPC = 0x0080
MFPR = 0x0040

# Frame control flags
TO_DS = 0x01
FROM_DS = 0x02
MORE_FRAG = 0x04
PROTECTED = 0x40

class Seq:
    n = 0
    @classmethod
    def next(cls):
        cls.n = (cls.n + 1) & 0xfff
        return cls.n

def hdr(fc, a1, a2, a3, flags=0, frag=0):
    return struct.pack("<BBH", fc, flags, 0) + a1 + a2 + a3 + struct.pack("<H", (Seq.next() << 4) | frag)

def ie(num, body): return bytes([num, len(body)]) + body

def rsn_ie(caps):
    # version 1, group CCMP, one pairwise CCMP, one AKM PSK, capabilities
    return ie(48, struct.pack("<H", 1) + b"\x00\x0f\xac\x04" + struct.pack("<H", 1) + b"\x00\x0f\xac\x04" +
              struct.pack("<H", 1) + b"\x00\x0f\xac\x02" + struct.pack("<H", caps))

# HT operation: primary channel 6, then 21 bytes of zeroes (22 in all, 802.11-2020 9.4.2.56)
def ht_op(length=22):
    return ie(61, b"\x06" + b"\x00" * (length - 1))

# ESS + privacy
CAPABILITY = 0x0011

def beacon(t, ssid, caps, ht_len=22, src=AP):
    body = struct.pack("<QHH", 50_000_000 + t, 100, CAPABILITY) + ie(0, ssid) + RATES + ie(3, b"\x06") + \
        rsn_ie(caps) + ht_op(ht_len)
    return (t, hdr(0x80, BC, src, src) + body)

def probe_resp(t, ssid, caps):
    body = struct.pack("<QHH", 50_000_000 + t, 100, CAPABILITY) + ie(0, ssid) + RATES + ie(3, b"\x06") + rsn_ie(caps)
    return (t, hdr(0x50, CLIENT, AP, AP) + body)

def probe_req(t, ssid):
    return (t, hdr(0x40, BC, CLIENT, BC) + ie(0, ssid) + RATES)

# Power capability: minimum and maximum transmit power, dBm
POWER_MIN = 3
POWER_MAX = 20

# ssid None leaves the SSID element out
def client_ies(caps, extra=b"", ssid=SSID, rsn=None):
    return (b"" if ssid is None else ie(0, ssid)) + RATES + ie(33, bytes([POWER_MIN, POWER_MAX])) + \
        (rsn_ie(caps) if rsn is None else rsn) + extra

def assoc_req(t, caps, extra=b"", ssid=SSID, rsn=None):
    return (t, hdr(0x00, AP, CLIENT, AP) + struct.pack("<HH", CAPABILITY, 10) + client_ies(caps, extra, ssid, rsn))

def reassoc_req(t, caps, extra=b""):
    # the current AP field names the BSS it roams from; here the same one
    return (t, hdr(0x20, AP, CLIENT, AP) + struct.pack("<HH", CAPABILITY, 10) + AP + client_ies(caps, extra))

def beacons(ssid, caps, count=20, start=0, src=AP):
    return [beacon(start + i * 102_400, ssid, caps, src=src) for i in range(count)]

# A mobility domain element must hold 3 bytes; 1 makes the IE dissector fail after the RSN
# element was read
BAD_MOBILITY = ie(54, b"\x01")

# Action frames: a station to its AP (address 1 and 3 the BSSID), or the AP to the station
def action(t, body, to_ap=True, a3=None, flags=0):
    a1, a2 = (AP, CLIENT) if to_ap else (CLIENT, AP)
    return (t, hdr(0xd0, a1, a2, AP if a3 is None else a3, flags) + body)

# Category, action, dialog token, then a neighbor report request's SSID element
def nbr_request(category, ssid_len):
    return bytes([category, 4, 1]) + ie(0, b"s" * ssid_len)

# GAS initial request: dialog token, advertisement protocol (ANQP), query length, query
def gas_request(query_len, query_bytes):
    return bytes([4, 10, 1]) + ie(108, b"\x00\x00") + struct.pack("<H", query_len) + b"q" * query_bytes

# VHT group ID management: 8 bytes of membership status, 16 of user positions
VHT_GID = bytes([21, 1]) + b"\x00" * 24

# RSN element bodies with a pairwise count of 4 but one suite, and a PMKID count of 2 with one
RSN_PAIRWISE_OVER = ie(48, struct.pack("<H", 1) + b"\x00\x0f\xac\x04" + struct.pack("<H", 4) +
                       b"\x00\x0f\xac\x04" + struct.pack("<H", 1) + b"\x00\x0f\xac\x02" + struct.pack("<H", 0))
RSN_PMKID_OVER = ie(48, struct.pack("<H", 1) + b"\x00\x0f\xac\x04" + struct.pack("<H", 1) +
                    b"\x00\x0f\xac\x04" + struct.pack("<H", 1) + b"\x00\x0f\xac\x04" + struct.pack("<H", 0) +
                    struct.pack("<H", 2) + b"p" * 16)

def owe_dh(group, key_len):
    return ie(255, bytes([32]) + struct.pack("<H", group) + b"k" * key_len)

# FT authentication (algorithm 2, sequence 1, status 0) with elements
def ft_auth(t, elements):
    return auth(t, 2, 1, elements)

def auth(t, alg, seq, body):
    return (t, hdr(0xb0, AP, CLIENT, AP) + struct.pack("<HHH", alg, seq, 0) + body)

# Bytes that read as an HT operation element of 16 bytes if walked as elements
NOT_ELEMENTS = bytes([0x3d, 0x10]) + bytes(range(1, 63))

# FILS: RSN with a FILS AKM, FILS Nonce, FILS Session; anything after the session is ciphertext
RSN_FILS = ie(48, struct.pack("<H", 1) + b"\x00\x0f\xac\x04" + struct.pack("<H", 1) + b"\x00\x0f\xac\x04" +
              struct.pack("<H", 1) + b"\x00\x0f\xac\x10" + struct.pack("<H", 0))
FILS_NONCE = ie(255, b"\x0d" + b"\x11" * 16)
FILS_SESSION = ie(255, b"\x04" + b"\x22" * 8)
# Ciphertext that reads as an HT operation, an RSN element with a pairwise count of 4 and one
# suite, and an OWE element with the wrong key length
FILS_CIPHERTEXT = ht_op(17) + RSN_PAIRWISE_OVER + ie(255, bytes([32]) + struct.pack("<H", 19) + b"k" * 40)

LLC_EAPOL = b"\xaa\xaa\x03\x00\x00\x00\x88\x8e"

# An EAPOL-Key frame (802.11-2020 12.7.2), RSN descriptor unless desc says otherwise
def eapol_key(key_info, replay=1, mic=b"m" * 16, key_data=b"", desc=2):
    body = struct.pack(">BHHQ", desc, key_info, 16, replay) + b"n" * 32 + b"\x00" * 16 + b"\x00" * 8 + \
        b"\x00" * 8 + mic + struct.pack(">H", len(key_data)) + key_data
    return LLC_EAPOL + struct.pack(">BBH", 2, 3, len(body)) + body

# A 3-address data frame from a station to its AP, or from the AP
def data_to_ap(t, body, src=CLIENT, bssid=AP, flags=0, frag=0):
    return (t, hdr(0x08, bssid, src, bssid, TO_DS | flags, frag) + body)

def data_from_ap(t, body):
    return (t, hdr(0x08, CLIENT, AP, AP, FROM_DS) + body)

LLC_IP = b"\xaa\xaa\x03\x00\x00\x00\x08\x00"

# The scenarios whose frames get a radiotap header, and its flags (0x40: failed FCS check)
RADIOTAP_FLAGS = {"wnm_26_badfcs": 0x40, "wnm_26_radiotap": 0x00}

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

    # EAPOLSTAINVALID
    if name == "eapol_01ff_to_ap":
        # the message 3 sent to the AP: version 7, reserved bits, install, ack, MIC, zero MIC
        return beacons(SSID, 0) + [data_to_ap(t, eapol_key(0x01ff, replay=0x10000, mic=b"\x00" * 16))]
    if name == "eapol_request_nomic":
        return beacons(SSID, 0) + [data_to_ap(t, eapol_key(0x0802, mic=b"\x00" * 16))]
    if name == "eapol_m2_normal":
        return beacons(SSID, 0) + [data_from_ap(t - 5 * MS, eapol_key(0x008a)),
                                   data_to_ap(t, eapol_key(0x010a, key_data=rsn_ie(0)))]
    if name == "eapol_ack_from_ap":
        # the AP's own message 1 and 3, sent from the DS side
        return beacons(SSID, 0) + [data_from_ap(t, eapol_key(0x008a)), data_from_ap(t + MS, eapol_key(0x13ca))]
    if name == "eapol_ack_beaconing_sender":
        # Key Ack from a sender that beacons itself (a repeater's uplink), to another AP
        return beacons(SSID, 0) + beacons(b"other-net", 0, src=AP2) + \
            [data_to_ap(t, eapol_key(0x008a), src=AP2)]
    if name == "eapol_ack_no_beacons":
        # nothing says the destination is an AP
        return [data_to_ap(t, eapol_key(0x01ff, mic=b"\x00" * 16))]
    if name == "eapol_protected":
        return beacons(SSID, 0) + [data_to_ap(t, b"\x00" * 8 + eapol_key(0x01ff), flags=PROTECTED)]

    # MTWIFIACTIONLEN
    if name == "ft_1100":
        return beacons(SSID, 0) + [action(t, bytes([6, 1]) + b"f" * 1098)]
    if name == "ft_400":
        return beacons(SSID, 0) + [action(t, bytes([6, 1]) + b"f" * 398)]
    if name == "wnm_26":
        return beacons(SSID, 0) + [action(t, bytes([10, 26]))]
    if name == "wnm_27":
        return beacons(SSID, 0) + [action(t, bytes([10, 26, 1]))]
    if name == "wnm_26_cut":
        # captured 26 bytes of a 40 byte frame: can't be judged short
        return beacons(SSID, 0) + [action(t, bytes([10, 26])) + (40,)]
    if name in RADIOTAP_FLAGS:
        return [action(t, bytes([10, 26]))]
    if name == "btm_short":
        return beacons(SSID, 0) + [action(t, bytes([10, 6, 1]))]
    if name == "gas_ff00":
        return beacons(SSID, 0) + [action(t, gas_request(0xff00, 10))]
    if name == "gas_ok":
        return beacons(SSID, 0) + [action(t, gas_request(10, 10))]
    if name == "nbr_ssid_34_cat5":
        return beacons(SSID, 0) + [action(t, nbr_request(5, 34))]
    if name == "nbr_ssid_34_cat85":
        return beacons(SSID, 0) + [action(t, nbr_request(0x85, 34))]
    if name == "nbr_ssid_32_cat85":
        return beacons(SSID, 0) + [action(t, nbr_request(0x85, 32))]
    if name == "wnm_zero_addr3":
        return beacons(SSID, 0) + [action(t, bytes([10, 26, 1, 0]), a3=ZERO)]
    if name == "vht_gid_wrong_dir":
        return beacons(SSID, 0) + [action(t, VHT_GID)]
    if name == "vht_gid_ok":
        return beacons(SSID, 0) + [action(t, VHT_GID, to_ap=False)]
    if name == "protected_action_pn":
        # CCMP headers whose first bytes read as a short VHT group ID frame (PN0 0x15, PN1 0x01)
        # and as a category 0x85 neighbor report request with a long SSID
        return beacons(SSID, 0) + [action(t, b"\x15\x01\x00\x20\x00\x00\x00\x00" + b"c" * 16, flags=PROTECTED),
                                   action(t + MS, b"\x85\x04\x01\x00\x22" + b"c" * 34, flags=PROTECTED)]

    # MTWIFIIELEN
    if name == "rsn_counts_assoc":
        return beacons(SSID, 0) + [assoc_req(t, 0, rsn=RSN_PAIRWISE_OVER)]
    if name == "rsn_counts_auth":
        return beacons(SSID, 0) + [ft_auth(t, RSN_PMKID_OVER)]
    if name == "owe_dh_200":
        return beacons(SSID, 0) + [assoc_req(t, 0, owe_dh(19, 197))]
    if name == "owe_dh_ok":
        return beacons(SSID, 0) + [assoc_req(t, 0, owe_dh(19, 32))]
    if name == "owe_dh_cut":
        # the 200 byte element cut off by the capture isn't judged
        frame = assoc_req(t, 0, owe_dh(19, 197))
        return beacons(SSID, 0) + [(frame[0], frame[1][:-100], len(frame[1]))]

    # Authentication and association bodies that aren't elements past a point
    if name == "fils_auth":
        # FILS SK with PFS (5) and FILS PK (6): group 19 and its key before the elements; FILS SK
        # (4): elements only, ending in FILS Wrapped Data
        return beacons(SSID, 0) + [
            auth(t, 5, 1, struct.pack("<H", 19) + NOT_ELEMENTS + RSN_FILS + FILS_NONCE + FILS_SESSION),
            auth(t + MS, 6, 1, struct.pack("<H", 19) + NOT_ELEMENTS + RSN_FILS + FILS_NONCE + FILS_SESSION),
            auth(t + 2 * MS, 4, 1, RSN_FILS + FILS_NONCE + FILS_SESSION + ie(255, b"\x08" + b"w" * 40))]
    if name == "fils_assoc":
        return beacons(SSID, 0) + [assoc_req(t, 0, FILS_SESSION + FILS_CIPHERTEXT, rsn=RSN_FILS)]
    if name == "fils_session_first":
        # a FILS Session element in front of a PSK association request hides nothing after it
        return beacons(SSID, 0) + [assoc_req(t, 0, owe_dh(19, 197), rsn=FILS_SESSION + rsn_ie(0))]
    if name == "sae_auth":
        # SAE commit (group, scalar, element), SAE confirm (send-confirm, confirm), and PASN (7)
        return beacons(SSID, 0) + [
            auth(t, 3, 1, struct.pack("<H", 19) + NOT_ELEMENTS[:32] + NOT_ELEMENTS),
            auth(t + MS, 3, 2, struct.pack("<H", 1) + NOT_ELEMENTS[:32]),
            auth(t + 2 * MS, 7, 1, NOT_ELEMENTS)]

    # BADFIXLENIE
    if name == "htop_23":
        return beacons(SSID, 0) + [beacon(t, SSID, 0, ht_len=23)]

    # MTWIFIFRAG
    if name == "frag_7900":
        return beacons(SSID, 0) + [data_to_ap(t, LLC_IP + b"d" * (7900 - 24 - 8), flags=MORE_FRAG)]
    if name == "frag_7800":
        return beacons(SSID, 0) + [data_to_ap(t, LLC_IP + b"d" * (7800 - 24 - 8), flags=MORE_FRAG)]
    if name == "frag_protected_short":
        return beacons(SSID, 0) + [data_to_ap(t, b"\x01\x00\x00\x20", flags=MORE_FRAG | PROTECTED)]
    if name == "frag_protected_ok":
        return beacons(SSID, 0) + [data_to_ap(t, b"\x01\x00\x00\x20\x00\x00\x00\x00" + b"c" * 40,
                                              flags=MORE_FRAG | PROTECTED)]
    raise SystemExit("unknown scenario " + name)

# Version 0, length 9, present: flags
def radiotap(flags):
    return struct.pack("<BBHIB", 0, 0, 9, 0x02, flags)

def write(name, outdir):
    frames = sorted(build(name), key=lambda f: f[0])
    rt = RADIOTAP_FLAGS.get(name)
    with open("%s/%s.pcap" % (outdir, name), "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535,
                            DLT_IEEE802_11 if rt is None else DLT_RADIOTAP))
        for frame in frames:
            t, data = frame[0], frame[1]
            if rt is not None:
                data = radiotap(rt) + data
            orig = frame[2] + len(data) - len(frame[1]) if len(frame) > 2 else len(data)
            f.write(struct.pack("<IIII", T0 + t // 1_000_000, t % 1_000_000, len(data), orig) + data)

if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("usage: mtwifi_pcaps.py <scenario> <outdir>")
    write(sys.argv[1], sys.argv[2])
