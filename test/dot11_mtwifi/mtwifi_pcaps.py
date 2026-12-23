# Test pcaps for the 802.11 association request checks (client capabilities taken from
# (re)association requests, and NOCLIENTMFP for a client without MFP joining a BSS that
# advertises MFP capable) and the SAEnguine single-frame checks (EAPOLSTAINVALID,
# MTWIFIACTIONLEN, MTWIFIIELEN, MTWIFIFRAG, UNPROTROBUSTACTION, and the BADFIXLENIE and LONGSSID
# extensions), and the SAEnguine association request checks (WPSASSOCBYPASS, OWEASSOCCRASH,
# SAEASSOCNOMFP) and authentication check (CLIENTREMOVAL), and FOURADDREAPOL, UNPROTDATARSN and
# RADARREPORT, and the PiSKuit MULTIAKMASSOC and OWEDHBADPOINT.
# Raw 802.11 (DLT 105) without FCS, or radiotap (DLT 127) for the FCS scenarios.  Written
# from the frame layouts in 802.11-2020, not from the published proof of concept (except
# WPS_LONG, which keeps the published element's bytes).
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
# A valid one: MDID, FT capability and policy
MDE = ie(54, b"\x34\x12\x01")

# Action frames: a station to its AP (address 1 and 3 the BSSID), or the AP to the station
def action(t, body, to_ap=True, a3=None, flags=0, a1=None, a2=None):
    d1, d2 = (AP, CLIENT) if to_ap else (CLIENT, AP)
    return (t, hdr(0xd0, d1 if a1 is None else a1, d2 if a2 is None else a2,
                   AP if a3 is None else a3, flags) + body)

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

# Association request checks (WPSASSOCBYPASS, OWEASSOCCRASH)
AKM_PSK, AKM_SAE, AKM_OWE = 2, 8, 18

# RSN with the given AKMs (00-0F-AC types) and capabilities (None leaves them out), group
# cipher CCMP unless given (1: WEP-40)
def rsn_akms(akms, caps, group=4):
    body = struct.pack("<H", 1) + b"\x00\x0f\xac" + bytes([group]) + struct.pack("<H", 1) + b"\x00\x0f\xac\x04" + \
        struct.pack("<H", len(akms)) + b"".join(b"\x00\x0f\xac" + bytes([a]) for a in akms) + \
        (b"" if caps is None else struct.pack("<H", caps))
    return ie(48, body)

# WPS with no attributes, and with version 1.0 and request type 1 (enrollee)
WPS_MIN = ie(221, b"\x00\x50\xf2\x04")
WPS_SHORT = ie(221, b"\x00\x50\xf2\x04\x10\x4a\x00\x01\x10\x10\x3a\x00\x01\x01")
# Version of length 0, then request type 1
WPS_ZERO_LEN_VERSION = ie(221, b"\x00\x50\xf2\x04\x10\x4a\x00\x00\x10\x3a\x00\x01\x01")
# What wpa_supplicant sends: version 1.0, request type 1, WFA vendor extension with Version2 2.0
WPS_SUPPLICANT = ie(221, b"\x00\x50\xf2\x04\x10\x4a\x00\x01\x10\x10\x3a\x00\x01\x01" +
                    b"\x10\x49\x00\x06\x00\x37\x2a\x00\x01\x20")
# Version, request type 0, config methods and an all-zero UUID-E, as the published element
# writes it: its length of 29 ends 5 bytes into the UUID, and the other 11 zero bytes follow it
WPS_LONG = bytes([0xdd, 0x1d]) + b"\x00\x50\xf2\x04\x10\x4a\x00\x01\x10\x10\x3a\x00\x01\x00" + \
    b"\x10\x08\x00\x02\x31\x48\x10\x47\x00\x10" + b"\x00" * 16
# P2P with a P2P capability attribute
P2P_IE = ie(221, b"\x50\x6f\x9a\x09\x02\x02\x00\x25\x00")
OWE_DH = owe_dh(19, 32)
EXT_CAPS = ie(127, b"\x04\x00\x08\x00\x00\x00\x00\x40")

# A beacon with the given RSN element (b"" for an open BSS) and extra elements
def adv_beacon(t, ssid, rsn, extra=b""):
    body = struct.pack("<QHH", 50_000_000 + t, 100, CAPABILITY if rsn else 0x0001) + ie(0, ssid) + RATES + \
        ie(3, b"\x06") + rsn + ht_op() + extra
    return (t, hdr(0x80, BC, AP, AP) + body)

def adv_beacons(ssid, rsn, extra=b"", count=20, start=0, step=102_400):
    return [adv_beacon(start + i * step, ssid, rsn, extra) for i in range(count)]

def adv_probe_resp(t, ssid, rsn, extra=b""):
    body = struct.pack("<QHH", 50_000_000 + t, 100, CAPABILITY) + ie(0, ssid) + RATES + ie(3, b"\x06") + rsn + extra
    return (t, hdr(0x50, CLIENT, AP, AP) + body)

# A (re)association request with the given elements after the SSID, rates and power capability
def assoc_with(t, elements, reassoc=False, dst=AP):
    fixed = struct.pack("<HH", CAPABILITY, 10) + (AP if reassoc else b"")
    return (t, hdr(0x20 if reassoc else 0x00, dst, CLIENT, AP) + fixed + ie(0, SSID) + RATES +
            ie(33, bytes([POWER_MIN, POWER_MAX])) + elements)

def cut(frame, n):
    return (frame[0], frame[1][:-n], len(frame[1]))

PSK_BSS = rsn_akms([AKM_PSK], MFPC)
SAE_BSS = rsn_akms([AKM_SAE], MFPC | MFPR)
OWE_BSS = rsn_akms([AKM_OWE], MFPC)
PSK_REQ = rsn_akms([AKM_PSK], MFPC)
SAE_REQ = rsn_akms([AKM_SAE], MFPC | MFPR)
TRANS_BSS = rsn_akms([AKM_PSK, AKM_SAE], MFPC)

# Partial elements at the end of an uncut request (dd04: a vendor element 2 bytes short), and a
# vendor element whose length runs past the end, swallowing the whole elements after it
TAILS = {"dd": b"\xdd", "30": b"\x30", "ff05": b"\xff\x05", "dd04": b"\xdd\x04\x00\x00"}
SWALLOW = b"\xdd\x60" + EXT_CAPS + ie(50, b"\x0c\x12\x18\x60")

def build_assoc_checks(name, t):
    # An overrunning element doesn't hide the elements before it from either check
    for k, tail in TAILS.items():
        if name == "wps_tail_" + k:
            return adv_beacons(SSID, SAE_BSS) + [assoc_with(t, SAE_REQ + WPS_MIN + tail)]
        if name == "owe_nodh_tail_" + k:
            return adv_beacons(SSID, OWE_BSS) + [assoc_with(t, rsn_akms([AKM_OWE], MFPC) + tail)]
    if name == "wps_swallowed":
        return adv_beacons(SSID, SAE_BSS) + [assoc_with(t, SAE_REQ + WPS_MIN + SWALLOW)]
    if name == "owe_nodh_swallowed":
        return adv_beacons(SSID, OWE_BSS) + [assoc_with(t, rsn_akms([AKM_OWE], MFPC) + SWALLOW)]
    if name == "auth_protected":
        # a protected authentication whose ciphertext reads as an open one with a bad HT
        # operation length isn't walked, and is CLIENTREMOVAL's to an RSN network
        return adv_beacons(SSID, SAE_BSS) + [
            (t - 50 * MS, hdr(0xb0, AP, CLIENT, AP, flags=PROTECTED) + struct.pack("<HHH", 0, 1, 0) + NOT_ELEMENTS),
            assoc_with(t, SAE_REQ)]
    if name == "wps_self_addressed":
        # addressed to its own sender: checked once
        return adv_beacons(SSID, PSK_BSS) + [assoc_with(t, WPS_SHORT, dst=CLIENT)]

    # WPSASSOCBYPASS
    if name == "wps_nowps_bss":
        return adv_beacons(SSID, PSK_BSS) + [assoc_with(t, WPS_SHORT)]
    if name == "wps_rsn_nowps_bss":
        return adv_beacons(SSID, PSK_BSS) + [assoc_with(t, PSK_REQ + WPS_SHORT)]
    if name == "wps_reassoc_nowps_bss":
        return adv_beacons(SSID, PSK_BSS) + [assoc_with(t, WPS_MIN, reassoc=True)]
    if name == "wps_sae_only":
        return adv_beacons(SSID, SAE_BSS) + [assoc_with(t, SAE_REQ + WPS_MIN)]
    if name == "wps_sae_only_wps_beacons":
        return adv_beacons(SSID, SAE_BSS, WPS_SHORT) + [assoc_with(t, SAE_REQ + WPS_MIN)]
    if name == "wps_mfpr_wps_beacons":
        return adv_beacons(SSID, rsn_akms([AKM_PSK], MFPC | MFPR), WPS_SHORT) + [assoc_with(t, WPS_SHORT)]
    if name == "wps_rsn_wps_bss":
        return adv_beacons(SSID, PSK_BSS, WPS_SHORT) + [assoc_with(t, PSK_REQ + WPS_SHORT)]
    if name == "wps_enrollee":
        return adv_beacons(SSID, PSK_BSS, WPS_SHORT) + [assoc_with(t, WPS_SHORT)]
    if name == "wps_left_beacons":
        # WPS in the beacons, then not: the last clean beacon decides
        return adv_beacons(SSID, PSK_BSS, WPS_SHORT) + adv_beacons(SSID, PSK_BSS, count=3, start=2_100_000) + \
            [assoc_with(t, WPS_SHORT)]
    if name == "wps_unclean_wps_beacons":
        # clean beacons without WPS alternating with uncut beacons carrying WPS and a partial
        # element, newest last: the WPS element counts whatever follows it
        return [adv_beacon(i * 102_400, SSID, PSK_BSS, WPS_SHORT + b"\xdd" if i % 2 else b"") for i in range(20)] + \
            [assoc_with(t, WPS_SHORT)]
    if name == "wps_p2p_join":
        # a P2P group owner without WPS in its beacons, joined with WPS and P2P elements
        return adv_beacons(SSID, PSK_BSS, P2P_IE) + [assoc_with(t, WPS_SHORT + P2P_IE)]
    if name == "wps_p2p_nonp2p_bss":
        return adv_beacons(SSID, PSK_BSS) + [assoc_with(t, WPS_SHORT + P2P_IE)]
    if name == "wps_cut":
        return adv_beacons(SSID, PSK_BSS) + [cut(assoc_with(t, WPS_SHORT + EXT_CAPS), 4)]
    if name == "wps_no_beacons":
        return [assoc_with(t, WPS_SHORT)]
    if name == "wps_open_bss":
        return adv_beacons(SSID, b"") + [assoc_with(t, WPS_SHORT)]
    if name == "wps_beacons_cut":
        return [cut(b, 3) for b in adv_beacons(SSID, PSK_BSS)] + [assoc_with(t, WPS_SHORT)]
    if name == "wps_beacons_unclean":
        # a partial element at the end of every beacon
        return adv_beacons(SSID, PSK_BSS, b"\xdd") + [assoc_with(t, WPS_SHORT)]
    if name == "wps_probe_resp_only":
        return [adv_probe_resp(t - 10 * MS, SSID, PSK_BSS), assoc_with(t, WPS_SHORT)]
    if name == "wps_hidden":
        return adv_beacons(b"", PSK_BSS) + [assoc_with(t, WPS_SHORT)]
    if name == "wps_long_sae_mfpr":
        return adv_beacons(SSID, SAE_BSS) + [assoc_with(t, SAE_REQ + WPS_LONG)]
    if name == "wps_short_sae":
        return adv_beacons(SSID, SAE_BSS) + [assoc_with(t, SAE_REQ + WPS_SHORT)]
    if name == "wps_short_psk_rsn_sae_only_bss":
        return adv_beacons(SSID, SAE_BSS) + [assoc_with(t, PSK_REQ + WPS_SHORT)]
    if name == "wps_short_no_rsn_sae_only_bss":
        return adv_beacons(SSID, SAE_BSS) + [assoc_with(t, WPS_SHORT)]
    if name == "wps_short_sae_cut_after_rsn_and_wps":
        return adv_beacons(SSID, SAE_BSS) + [cut(assoc_with(t, SAE_REQ + WPS_SHORT + EXT_CAPS), 4)]
    if name == "wps_zero_len_version":
        return adv_beacons(SSID, PSK_BSS, WPS_SHORT) + [assoc_with(t, WPS_ZERO_LEN_VERSION)]
    if name == "wps_enrollee_wpa2":
        return adv_beacons(SSID, PSK_BSS, WPS_SHORT) + [assoc_with(t, WPS_SUPPLICANT)]
    if name == "wps_min_cut":
        return adv_beacons(SSID, PSK_BSS) + [cut(assoc_with(t, WPS_MIN), 2)]
    if name == "wps_min_open_bss":
        return adv_beacons(SSID, b"") + [assoc_with(t, WPS_MIN)]
    # A forged probe response from the BSSID just before the request changes nothing the
    # beacons said about RSN or P2P
    if name == "wps_forged_open_probe_resp":
        return adv_beacons(SSID, SAE_BSS) + [adv_probe_resp(t - 10 * MS, SSID, b""),
                                            assoc_with(t, SAE_REQ + WPS_MIN)]
    if name == "wps_forged_p2p_probe_resp":
        return adv_beacons(SSID, PSK_BSS) + [adv_probe_resp(t - 10 * MS, SSID, PSK_BSS, P2P_IE),
                                            assoc_with(t, PSK_REQ + WPS_SHORT + P2P_IE)]
    # Nor one adding PSK to an SAE-only BSS without MFPR, which would make it look like transition mode
    if name == "wps_forged_psk_probe_resp_sae_bss":
        return adv_beacons(SSID, rsn_akms([AKM_SAE], MFPC)) + [adv_probe_resp(t - 10 * MS, SSID, TRANS_BSS),
                                                               assoc_with(t, WPS_SHORT)]
    # A harmless RSN element first doesn't hide the SAE one after it
    if name == "wps_decoy_psk_rsn_then_sae":
        return adv_beacons(SSID, PSK_BSS, WPS_SHORT) + [assoc_with(t, PSK_REQ + SAE_REQ + WPS_SHORT)]
    # Wi-Fi Direct R2: WPS provisioning to a group owner requiring SAE and MFP, then its SAE join
    if name == "wps_p2p_sae_go":
        return adv_beacons(SSID, SAE_BSS, P2P_IE) + [assoc_with(t, WPS_SUPPLICANT + P2P_IE),
                                                    assoc_with(t + 1_100 * MS, SAE_REQ + WPS_SUPPLICANT + P2P_IE)]
    # A transition-mode client joining with SAE that adds an enrollee's WPS element
    if name == "wps_sae_transition_wps_bss":
        return adv_beacons(SSID, TRANS_BSS, WPS_SHORT) + [assoc_with(t, rsn_akms([AKM_SAE], MFPC) + WPS_SUPPLICANT)]
    if name == "wps_rsn_beacons_cut":
        return [cut(b, 3) for b in adv_beacons(SSID, PSK_BSS)] + [assoc_with(t, PSK_REQ + WPS_SHORT)]

    # Duplicate RSN elements (MTWIFIIELEN), a harmless one first
    if name == "rsn_dup_assoc":
        return adv_beacons(SSID, PSK_BSS) + [assoc_with(t, PSK_REQ + PSK_REQ)]
    if name == "rsn_dup_decoy_sae_caps0":
        return adv_beacons(SSID, SAE_BSS) + [assoc_with(t, PSK_REQ + rsn_akms([AKM_SAE], 0))]

    # OWEASSOCCRASH
    if name == "owe_psk_owe":
        return adv_beacons(SSID, OWE_BSS) + [assoc_with(t, rsn_akms([AKM_PSK, AKM_OWE], MFPC))]
    if name == "owe_psk_owe_cut":
        # cut in the extended capabilities after the whole RSN element
        return adv_beacons(SSID, OWE_BSS) + [cut(assoc_with(t, rsn_akms([AKM_PSK, AKM_OWE], MFPC) + EXT_CAPS), 4)]
    if name == "owe_nodh":
        return adv_beacons(SSID, OWE_BSS) + [assoc_with(t, rsn_akms([AKM_OWE], MFPC))]
    if name == "owe_sae_owe_then_wps":
        return adv_beacons(SSID, SAE_BSS) + [assoc_with(t, rsn_akms([AKM_SAE, AKM_OWE], MFPC | MFPR)),
                                            assoc_with(t + 1_100 * MS, SAE_REQ + WPS_MIN)]
    if name == "owe_sae_owe_wps_one_frame":
        return adv_beacons(SSID, SAE_BSS) + [assoc_with(t, rsn_akms([AKM_SAE, AKM_OWE], MFPC | MFPR) + WPS_SHORT)]
    if name == "owe_client_dh":
        return adv_beacons(SSID, OWE_BSS) + [assoc_with(t, rsn_akms([AKM_OWE], MFPC) + OWE_DH)]
    if name == "owe_cut_nodh":
        # the Diffie-Hellman element is where the capture cut the request
        return adv_beacons(SSID, OWE_BSS) + [cut(assoc_with(t, rsn_akms([AKM_OWE], MFPC) + OWE_DH), 30)]
    return None

# CLIENTREMOVAL: authentication frames naming an algorithm the BSS doesn't support (PoC 07:
# algorithm 1, sequence 1, status 0, no body, addresses 1 and 3 the BSSID)
AKM_FT_PSK, AKM_FT_SAE, AKM_FILS, AKM_UNKNOWN = 4, 9, 14, 26
FT_PSK_BSS = rsn_akms([AKM_PSK, AKM_FT_PSK], MFPC)
UNKNOWN_AKM_BSS = rsn_akms([AKM_PSK, AKM_UNKNOWN], MFPC)
WEP_GROUP_BSS = rsn_akms([AKM_PSK], 0, group=1)

# A WFA RSN Override element (50-6F-9A:type), its body an RSN element's after the version
def rsno(rsno_type, akms, caps):
    return ie(221, b"\x50\x6f\x9a" + bytes([rsno_type]) + rsn_akms(akms, caps)[4:])

# WPA3 compatibility mode (hostapd rsn_override_key_mgmt): PSK in the RSN element, SAE and
# SAE-EXT in the override elements
AKM_SAE_EXT = 24
COMPAT_RSNO = rsno(0x29, [AKM_SAE], MFPC | MFPR) + rsno(0x2a, [AKM_SAE_EXT], MFPC | MFPR)
# SAE commit: group 19, scalar, element
SAE_COMMIT = struct.pack("<H", 19) + b"s" * 32 + b"e" * 64
# A WEP-encrypted body (IV, ciphertext, ICV) whose IV reads as algorithm 1, sequence 1
WEP_BODY = b"\x01\x00\x01\x00" + b"c" * 136 + b"i" * 4

# A network without RSN that sets the privacy bit
def wep_beacons(count=20):
    return [(i * 102_400, hdr(0x80, BC, AP, AP) + struct.pack("<QHH", 50_000_000 + i * 102_400, 100, CAPABILITY) +
             ie(0, SSID) + RATES + ie(3, b"\x06") + ht_op()) for i in range(count)]

def protected_auth(t, body):
    return (t, hdr(0xb0, AP, CLIENT, AP, flags=PROTECTED) + body)

def build_client_removal(name, t):
    psk = adv_beacons(SSID, PSK_BSS)
    # Positive
    if name == "auth_alg1_rsn":
        return psk + [auth(t, 1, 1, b"")]
    if name == "auth_alg1_seq3_rsn":
        return psk + [auth(t, 1, 3, b"")]
    if name == "auth_alg3_psk_bss":
        return psk + [auth(t, 3, 1, SAE_COMMIT)]
    if name == "auth_alg2_no_ft_bss":
        return psk + [ft_auth(t, rsn_akms([AKM_FT_PSK], MFPC))]
    if name == "auth_alg4_no_fils_bss":
        return psk + [auth(t, 4, 1, RSN_FILS + FILS_NONCE + FILS_SESSION)]
    if name == "auth_alg6_open_bss":
        return adv_beacons(SSID, b"") + [auth(t, 6, 1, struct.pack("<H", 19) + NOT_ELEMENTS)]
    if name == "auth_alg_reserved":
        return psk + [auth(t, 0x1234, 1, b"")]
    if name == "auth_alg_reserved_no_beacon":
        return [auth(t, 0x1234, 1, b"")]
    if name == "auth_alg10_unassigned":
        return psk + [auth(t, 10, 1, b"")]
    if name == "auth_alg1_rsno_bss":
        return adv_beacons(SSID, PSK_BSS, COMPAT_RSNO) + [auth(t, 1, 1, b"")]
    if name == "auth_alg3_rsno_probe_resp_psk_bss":
        # a probe response with override elements after the PSK beacons changes nothing
        return psk + [adv_probe_resp(t - 10 * MS, SSID, PSK_BSS, COMPAT_RSNO), auth(t, 3, 1, SAE_COMMIT)]
    if name == "auth_protected_iv_alg1":
        return psk + [protected_auth(t, WEP_BODY)]
    if name == "auth_alg1_tail":
        # a stray byte where elements would start
        return psk + [auth(t, 1, 1, b"\xdd")]
    if name == "auth_alg1_cut_after_status":
        # a challenge text element the capture cut off; the algorithm was captured
        frame = auth(t, 1, 1, ie(16, b"x" * 128))
        return psk + [cut(frame, 130)]
    if name == "auth_alg3_forged_sae_probe_resp":
        # a probe response naming SAE after the PSK beacons changes nothing
        return psk + [adv_probe_resp(t - 10 * MS, SSID, SAE_BSS), auth(t, 3, 1, SAE_COMMIT)]
    # Negative
    if name == "auth_alg1_wep_bss":
        return wep_beacons() + [auth(t, 1, 1, b"")]
    if name == "auth_alg1_rsn_wep_group":
        return adv_beacons(SSID, WEP_GROUP_BSS) + [auth(t, 1, 1, b"")]
    if name == "auth_alg1_no_beacon":
        return [auth(t, 1, 1, b"")]
    if name == "auth_alg1_protected_seq3_wep_bss":
        return wep_beacons() + [auth(t - MS, 1, 1, b""), protected_auth(t, WEP_BODY)]
    if name == "auth_alg0_rsn":
        return psk + [auth(t, 0, 1, b"")]
    if name == "auth_alg7_pasn":
        return psk + [auth(t, 7, 1, NOT_ELEMENTS)]
    if name == "auth_alg_vendor":
        return psk + [auth(t, 0xffff, 1, NOT_ELEMENTS)]
    if name == "auth_alg8_1x":
        # 802.11bi: 802.1X over authentication frames
        return psk + [auth(t, 8, 1, NOT_ELEMENTS)]
    if name == "auth_alg9_eppke":
        return psk + [auth(t, 9, 1, NOT_ELEMENTS)]
    if name == "auth_alg3_rsno_bss":
        return adv_beacons(SSID, PSK_BSS, COMPAT_RSNO) + [auth(t, 3, 1, SAE_COMMIT)]
    if name == "auth_alg2_rsno_bss":
        # PSK in the RSN element, SAE and FT over SAE in the override
        return adv_beacons(SSID, PSK_BSS, rsno(0x29, [AKM_SAE, AKM_FT_SAE], MFPC | MFPR)) + \
            [ft_auth(t, rsn_akms([AKM_FT_SAE], MFPC | MFPR))]
    if name == "auth_alg3_psk_probe_resp_rsno_bss":
        # a probe response without the override elements after the beacons changes nothing
        return adv_beacons(SSID, PSK_BSS, COMPAT_RSNO) + [adv_probe_resp(t - 10 * MS, SSID, PSK_BSS),
                                                          auth(t, 3, 1, SAE_COMMIT)]
    if name == "auth_alg3_sae_bss":
        return adv_beacons(SSID, SAE_BSS) + [auth(t, 3, 1, SAE_COMMIT)]
    if name == "auth_alg3_ft_sae_bss":
        # an FT over SAE network's initial association uses SAE authentication
        return adv_beacons(SSID, rsn_akms([AKM_FT_SAE], MFPC | MFPR)) + [auth(t, 3, 1, SAE_COMMIT)]
    if name == "auth_alg2_ft_bss":
        return adv_beacons(SSID, FT_PSK_BSS) + [ft_auth(t, rsn_akms([AKM_FT_PSK], MFPC))]
    if name == "auth_alg3_unknown_akm_bss":
        return adv_beacons(SSID, UNKNOWN_AKM_BSS) + [auth(t, 3, 1, SAE_COMMIT)]
    if name == "auth_alg3_probe_resp_only":
        return [adv_probe_resp(t - 10 * MS, SSID, PSK_BSS), auth(t, 3, 1, SAE_COMMIT)]
    if name == "auth_alg1_cut_in_status":
        frame = auth(t, 1, 1, b"")
        return psk + [cut(frame, 1)]
    if name == "auth_alg1_from_ap":
        return psk + [(t, hdr(0xb0, CLIENT, AP, AP) + struct.pack("<HHH", 1, 2, 0) + ie(16, b"x" * 128))]
    if name == "auth_alg1_not_to_bssid":
        return psk + [(t, hdr(0xb0, AP2, CLIENT, AP) + struct.pack("<HHH", 1, 1, 0))]
    # FT on an open network: a Mobility Domain element in the beacon offers it
    if name == "auth_alg2_open_bss":
        return adv_beacons(SSID, b"") + [ft_auth(t, MDE)]
    if name == "auth_alg2_open_mde_bss":
        return adv_beacons(SSID, b"", MDE) + [ft_auth(t, MDE)]
    if name == "auth_alg2_open_mde_probe_resp":
        # a probe response with the element after open beacons without it changes nothing
        return adv_beacons(SSID, b"") + [adv_probe_resp(t - 10 * MS, SSID, b"", MDE), ft_auth(t, MDE)]
    return None

# SAEASSOCNOMFP: SAE without MFPC (PoC 02's primers: rsn(SAE, 0) and rsn([PSK, SAE], 0))
SAE_CAPS0 = rsn_akms([AKM_SAE], 0)
PSK_SAE_CAPS0 = rsn_akms([AKM_PSK, AKM_SAE], 0)

def build_sae_nomfp(name, t):
    sae = adv_beacons(SSID, SAE_BSS)
    # Positive
    if name == "sae_assoc_caps0_sae_only_bss":
        return sae + [assoc_with(t, SAE_CAPS0)]
    if name == "sae_assoc_caps0_sae_mfpc_bss":
        # SAE only, MFP capable but not required
        return adv_beacons(SSID, rsn_akms([AKM_SAE], MFPC)) + [assoc_with(t, SAE_CAPS0)]
    if name == "psk_sae_assoc_caps0":
        return adv_beacons(SSID, TRANS_BSS) + [assoc_with(t, PSK_SAE_CAPS0)]
    if name == "psk_sae_assoc_caps0_no_beacon":
        return [assoc_with(t, PSK_SAE_CAPS0)]
    if name == "sae_assoc_caps0_cut":
        return sae + [cut(assoc_with(t, SAE_CAPS0 + EXT_CAPS), 4)]
    if name == "sae_assoc_caps0_tail":
        return sae + [assoc_with(t, SAE_CAPS0 + b"\xdd")]
    if name == "sae_reassoc_caps0":
        return sae + [assoc_with(t, SAE_CAPS0, reassoc=True)]
    if name == "sae_assoc_caps0_forged_probe_resp":
        return sae + [adv_probe_resp(t - 10 * MS, SSID, TRANS_BSS), assoc_with(t, SAE_CAPS0)]
    # Negative
    if name == "sae_assoc_caps0_transition_bss":
        return adv_beacons(SSID, TRANS_BSS) + [assoc_with(t, SAE_CAPS0)]
    if name == "sae_assoc_mfpc":
        return sae + [assoc_with(t, rsn_akms([AKM_SAE], MFPC))]
    if name == "sae_assoc_caps_absent":
        return sae + [assoc_with(t, rsn_akms([AKM_SAE], None))]
    if name in ("sae_owe_caps0", "sae_owe_caps0_noowe"):
        # run.sh disables OWEASSOCCRASH for _noowe
        return sae + [assoc_with(t, rsn_akms([AKM_SAE, AKM_OWE], 0))]
    if name == "sae_owe_caps0_owe_rl":
        # run.sh limits OWEASSOCCRASH to one: the second request falls back to SAEASSOCNOMFP
        return sae + [assoc_with(t - MS, rsn_akms([AKM_SAE, AKM_OWE], 0)), assoc_with(t, rsn_akms([AKM_SAE, AKM_OWE], 0))]
    if name == "sae_assoc_caps0_no_beacon":
        return [assoc_with(t, SAE_CAPS0)]
    if name == "sae_assoc_rsn_cut":
        # cut inside the capabilities: no whole RSN element
        return sae + [cut(assoc_with(t, SAE_CAPS0), 1)]
    if name == "sae_assoc_caps0_not_to_bssid":
        return sae + [assoc_with(t, SAE_CAPS0, dst=CLIENT)]
    return None

# MULTIAKMASSOC (PiSKuit PoC 10): an RSN element listing several AKMs in a (re)association
# request, or in the key data of message 2 of the 4-way handshake
SUITE_DPP = b"\x50\x6f\x9a\x02"
AKM_PSK_SHA256 = 6

def ieee(akm): return b"\x00\x0f\xac" + bytes([akm])

# RSN with the given AKM suites as written (4 bytes each) and capabilities
def rsn_suites(suites, caps):
    return ie(48, struct.pack("<H", 1) + b"\x00\x0f\xac\x04" + struct.pack("<H", 1) + b"\x00\x0f\xac\x04" +
              struct.pack("<H", len(suites)) + b"".join(suites) + struct.pack("<H", caps))

PSK_NOMFP_BSS = rsn_akms([AKM_PSK], 0)
PSK_DPP = rsn_suites([ieee(AKM_PSK), SUITE_DPP], 0)
PSK_OWE = rsn_akms([AKM_PSK, AKM_OWE], 0)
# Message 1 from the AP, and message 2 as the PoC sends it: key info 0x0108 (MIC, pairwise,
# descriptor version 0), the request's RSN element in the key data
def m1_m2(t, key_data, key_info=0x0108, flags=0):
    return [data_from_ap(t - 5 * MS, eapol_key(0x008a)), data_to_ap(t, eapol_key(key_info, key_data=key_data), flags=flags)]

def build_multi_akm(name, t):
    psk = adv_beacons(SSID, PSK_NOMFP_BSS)
    open_auth = auth(t - 2 * MS, 0, 1, b"")
    # Positive
    if name == "multiakm_dpp":
        return psk + [open_auth, assoc_with(t, PSK_DPP)]
    if name == "multiakm_dpp_pmf":
        return psk + [open_auth, assoc_with(t, rsn_suites([ieee(AKM_PSK), SUITE_DPP], MFPC))]
    if name == "multiakm_dpp_reassoc":
        return psk + [assoc_with(t, PSK_DPP, reassoc=True)]
    if name == "multiakm_owe_nodh":
        return psk + [open_auth, assoc_with(t, PSK_OWE)]
    if name == "multiakm_owe_mfpc":
        return psk + [open_auth, assoc_with(t, rsn_akms([AKM_PSK, AKM_OWE], MFPC))]
    if name == "multiakm_owe_dh":
        return psk + [open_auth, assoc_with(t, PSK_OWE + OWE_DH)]
    if name == "multiakm_sae_primer":
        # PoC 02's transition-mode primer: open auth, then RSN {PSK, SAE} with capabilities 0
        return adv_beacons(SSID, TRANS_BSS) + [open_auth, assoc_with(t, PSK_SAE_CAPS0)]
    if name == "multiakm_generic":
        return psk + [assoc_with(t, rsn_akms([AKM_PSK, AKM_PSK_SHA256], 0))]
    if name == "multiakm_m2_only":
        # the association request was missed: only message 2 carries the list
        return psk + m1_m2(t, PSK_DPP)
    if name == "multiakm_m2_qos":
        # a QoS data message 2 with a 24-byte MIC
        body = eapol_key(0x010b, mic=b"m" * 24, key_data=PSK_OWE)
        return psk + [(t, hdr(0x88, AP, CLIENT, AP, TO_DS) + b"\x00\x00" + body)]
    if name == "multiakm_m2_secure":
        # message 4's Secure bit set on message 2: an AP may still take it as message 2
        return psk + m1_m2(t, PSK_DPP, key_info=0x0308)
    if name == "multiakm_m2_two_rsn":
        # a single-AKM RSN element ahead of the several-AKM one
        return psk + m1_m2(t, PSK_NOMFP_BSS + PSK_DPP)
    if name == "multiakm_m2_two_mics":
        # a vendor element whose bytes 6-7 make a 24-byte MIC fit too
        vend = ie(221, b"\x00\x11\x22\x01" + struct.pack(">H", len(PSK_DPP)))
        return psk + m1_m2(t, vend + PSK_DPP)
    if name == "multiakm_assoc_and_m2":
        # the request and its message 2 within a second both report
        return psk + [open_auth, assoc_with(t - 20 * MS, PSK_DPP)] + m1_m2(t, PSK_DPP)
    if name == "multiakm_low_flood":
        # harmless lists first don't use up the budget the DPP request needs
        return psk + [assoc_with(t - (20 - i) * MS, rsn_akms([AKM_PSK, AKM_PSK_SHA256], 0)) for i in range(10)] + \
            [open_auth, assoc_with(t, PSK_DPP)]
    # Negative
    if name == "multiakm_m4":
        # a normal handshake: message 2 with one AKM, message 4 (Secure) with no key data
        return psk + m1_m2(t - 10 * MS, PSK_NOMFP_BSS, key_info=0x010a) + \
            [data_from_ap(t - 5 * MS, eapol_key(0x13ca, key_data=b"\x00" * 56)),
             data_to_ap(t, eapol_key(0x030a, replay=2))]
    if name == "multiakm_dpp_single":
        return adv_beacons(SSID, rsn_suites([SUITE_DPP], MFPC)) + \
            [open_auth, assoc_with(t, rsn_suites([SUITE_DPP], MFPC))]
    if name == "multiakm_m2_from_ap":
        return psk + [data_from_ap(t, eapol_key(0x0108, key_data=PSK_DPP))]
    if name == "multiakm_m2_protected":
        return psk + [data_to_ap(t, b"\x00" * 8 + eapol_key(0x0108, key_data=PSK_DPP), flags=PROTECTED)]
    if name == "multiakm_m2_not_to_ap":
        # to-DS, but addressed to another station behind the AP
        body = eapol_key(0x0108, key_data=PSK_DPP)
        return psk + [(t, hdr(0x08, AP, CLIENT, AP2, TO_DS) + body)]
    if name == "multiakm_m2_cut":
        # cut inside the key data: the body isn't captured whole
        return psk + [data_from_ap(t - 5 * MS, eapol_key(0x008a)),
                      cut(data_to_ap(t, eapol_key(0x0108, key_data=PSK_DPP)), 3)]
    return None

# OWEDHBADPOINT: the primes and generator x coordinates of P-256, P-384 and P-521 (FIPS 186-4
# D.1.2), and the x-only key sizes (RFC 8110 4.4)
OWE_CURVES = {
    19: (32, 2**256 - 2**224 + 2**192 + 2**96 - 1,
         0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296),
    20: (48, 2**384 - 2**128 - 2**96 + 2**32 - 1,
         0xaa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7),
    21: (66, 2**521 - 1,
         0xc6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66),
}

# An OWE Diffie-Hellman element with this x; the smallest x >= 5 with no point is 7 on P-256
# (PoC 10 --akm owe-badx) and 5 on P-384 and P-521
def owe_dh_x(group, x, size=None):
    size = size or OWE_CURVES[group][0]
    return ie(255, bytes([32]) + struct.pack("<H", group) + x.to_bytes(size, "big"))

OWE_BADX = owe_dh_x(19, 7)
OWE_REQ = rsn_akms([AKM_OWE], MFPC)

def owe_gx(group): return owe_dh_x(group, OWE_CURVES[group][2])

def build_owe_point(name, t):
    psk = adv_beacons(SSID, PSK_NOMFP_BSS)
    owe = adv_beacons(SSID, OWE_BSS)
    open_auth = auth(t - 2 * MS, 0, 1, b"")
    # Positive
    if name == "owe_badx_psk":
        # PoC 10 --akm owe-badx: {PSK, OWE} to a password network
        return psk + [open_auth, assoc_with(t, PSK_OWE + OWE_BADX)]
    if name == "owe_badx_owe_only":
        return owe + [open_auth, assoc_with(t, OWE_REQ + OWE_BADX)]
    if name == "owe_badx_reassoc":
        return owe + [assoc_with(t, OWE_REQ + OWE_BADX, reassoc=True)]
    if name == "owe_badx_p384":
        return owe + [assoc_with(t, OWE_REQ + owe_dh_x(20, 5))]
    if name == "owe_badx_p521":
        return owe + [assoc_with(t, OWE_REQ + owe_dh_x(21, 5))]
    if name == "owe_x_ge_p":
        return owe + [assoc_with(t, OWE_REQ + owe_dh_x(19, OWE_CURVES[19][1]))]
    if name == "owe_x_ge_p_p521":
        return owe + [assoc_with(t, OWE_REQ + owe_dh_x(21, OWE_CURVES[21][1] + 1))]
    if name == "owe_badx_tail":
        # a stray byte after the element
        return owe + [assoc_with(t, OWE_REQ + OWE_BADX + b"\xdd")]
    if name == "owe_badx_cut_after":
        # cut in an element after the whole Diffie-Hellman element
        return owe + [cut(assoc_with(t, OWE_REQ + OWE_BADX + EXT_CAPS), 3)]
    # Every element is checked, not only the first; one alert of each kind a frame
    if name == "owe_dup_badx_second":
        return owe + [assoc_with(t, OWE_REQ + owe_gx(19) + OWE_BADX)]
    if name == "owe_dup_long_second":
        return owe + [assoc_with(t, OWE_REQ + owe_gx(19) + owe_dh_x(19, 7, 197))]
    if name == "owe_dup_badx_both":
        return owe + [assoc_with(t, OWE_REQ + OWE_BADX + owe_dh_x(20, 5))]
    if name == "owe_dup_badx_middle":
        return owe + [assoc_with(t, OWE_REQ + owe_gx(19) + OWE_BADX + owe_gx(19))]
    if name in ("owe_multi_flood", "owe_multi_flood_hi"):
        # from the audit's probe: 59 elements a request once used 59 checks of the budget
        return owe + [assoc_with(t + i * MS, OWE_REQ + owe_gx(19) * 59) for i in range(100)] + \
            [assoc_with(t + 100 * MS, OWE_REQ + OWE_BADX)]
    if name == "owe_dup_long_then_badx":
        return owe + [assoc_with(t, OWE_REQ + owe_dh_x(19, 7, 197) + OWE_BADX)]
    if name == "owe_two_sources":
        # source A: valid keys every 2 ms for 3 s, far over run.sh's 2 checks a second; source B
        # (owe_two_sources_b, run.sh adds it): one bad key in the middle of the flood
        return owe + [assoc_with(500 * MS + i * 2 * MS, OWE_REQ + owe_gx(19)) for i in range(1500)]
    if name == "owe_two_sources_b":
        return owe + [assoc_with(t, OWE_REQ + OWE_BADX)]
    if name in ("owe_badx_budget", "owe_valid_flood"):
        # run.sh allows 2 checks a second
        dh = OWE_BADX if name == "owe_badx_budget" else owe_gx(19)
        return owe + [assoc_with(t + i * MS, OWE_REQ + dh) for i in range(20)]
    # Negative
    if name in ("owe_valid_g19", "owe_valid_g20", "owe_valid_g21"):
        return owe + [open_auth, assoc_with(t, OWE_REQ + owe_gx(int(name[-2:])))]
    if name == "owe_valid_psk_owe":
        # a valid key among several AKMs is MULTIAKMASSOC's only
        return psk + [open_auth, assoc_with(t, PSK_OWE + owe_gx(19))]
    if name == "owe_badx_cut":
        # cut inside the Diffie-Hellman element: no whole key to check
        return owe + [cut(assoc_with(t, OWE_REQ + OWE_BADX), 3)]
    # the plain request, run with the check off, with radiotap saying the FCS check failed, and
    # (raising it) with radiotap saying nothing about the FCS
    if name in ("owe_badx_off", "owe_badx_badfcs", "owe_badx_radiotap"):
        return owe + [assoc_with(t, OWE_REQ + OWE_BADX)]
    if name == "owe_badx_group22":
        # an unknown group of a known key size isn't checked
        return owe + [assoc_with(t, OWE_REQ + owe_dh_x(22, 7, 32))]
    if name == "owe_badx_assoc_resp":
        # the AP's own element in its association response
        body = struct.pack("<HHH", CAPABILITY, 0, 0xc001) + RATES + OWE_REQ + OWE_BADX
        return owe + [(t, hdr(0x10, CLIENT, AP, AP) + body)]
    return None

# The scenarios whose frames get a radiotap header, and its flags (0x40: failed FCS check)
RADIOTAP_FLAGS = {"wnm_26_badfcs": 0x40, "wnm_26_radiotap": 0x00, "owe_badx_badfcs": 0x40,
                  "owe_badx_radiotap": 0x00}

# UNPROTROBUSTACTION: robust categories with the error bit (bit 7) set.  The neighbor report
# request is the layout PoC 09 sends: category, action 4, dialog token, the network's SSID element
NBR_REQ_85 = bytes([0x85, 4, 0x40]) + ie(0, SSID)

def build_unprot_robust_action(name, t):
    if name == "cat85_nbr_req_ssid8":
        return [action(t, NBR_REQ_85)]
    if name == "cat85_nbr_req_tail":
        # a stray byte after the SSID element
        return [action(t, NBR_REQ_85 + b"\xdd")]
    if name == "cat85_nbr_req_ssid_overrun":
        # an SSID element declaring 20 bytes with 8 left in the frame
        return [action(t, bytes([0x85, 4, 0x40, 0, 20]) + SSID)]
    if name == "cat85_nbr_req_bad_ssid_len":
        # an SSID element declaring 34 bytes with 8 left: MTWIFIACTIONLEN's long SSID
        return [action(t, bytes([0x85, 4, 0x40, 0, 34]) + SSID)]
    if name == "cat85_cut_after_action":
        # captured to the action code, sent whole
        return [cut(action(t, NBR_REQ_85), len(NBR_REQ_85) - 2)]
    if name == "cat85_cut_after_category":
        return [cut(action(t, NBR_REQ_85), len(NBR_REQ_85) - 1)]
    if name == "cat88_sa_query":
        # SA Query request, transaction identifier
        return [action(t, bytes([0x88, 0, 0x12, 0x34]))]
    if name == "cat86_ft_request":
        # FT request: STA address, target AP address, then elements
        return [action(t, bytes([0x86, 1]) + CLIENT + AP2 + rsn_ie(MFPC))]
    if name == "cat86_ft_1100":
        return [action(t, bytes([0x86, 1]) + b"f" * 1098)]
    if name == "cat8a_btm_query":
        # BSS transition management query: dialog token, reason
        return [action(t, bytes([0x8a, 6, 1, 0]))]
    if name == "cat8a_wnm_sleep":
        # WNM sleep mode request: dialog token, WNM sleep mode element (enter, interval 10)
        return [action(t, bytes([0x8a, 16, 1]) + ie(93, bytes([0, 0, 10, 0])))]
    if name == "cat85_ssid34_noalen":
        # MTWIFIACTIONLEN's long SSID, with MTWIFIACTIONLEN disabled by run.sh
        return [action(t, nbr_request(0x85, 34))]
    if name == "cat85_ssid_rl":
        # MTWIFIACTIONLEN's long SSID six times (33 to 38 bytes), with MTWIFIACTIONLEN limited to
        # 2 by run.sh: each frame raises one alert or the other
        return [action(t + i * MS, nbr_request(0x85, 33 + i)) for i in range(6)]
    if name == "cat8a_passpoint_return":
        # a station returning its Passpoint AP's WNM notification request: dialog token, type 1
        # (vendor specific), a WFA subscription remediation subelement (server URL, method)
        url = b"http://example.invalid/r"
        hs20 = b"\x50\x6f\x9a\x00" + bytes([len(url)]) + url + b"\x01"
        return [action(t, bytes([0x8a, 26, 1, 1]) + ie(221, hs20))]
    if name in ("cat8a_wnm_notify_short", "cat8a_wnm_notify_short_noalen"):
        return [action(t, bytes([0x8a, 26, 1]))]
    if name == "cat85_rm_request_return":
        # a station returning its AP's radio measurement request (beacon report, 802.11-2020
        # 9.6.6.2): dialog token, repetitions, measurement request element
        return [action(t, bytes([0x85, 0, 1, 0, 0]) + ie(38, bytes([1, 0, 5]) + b"\x00" * 13))]
    if name == "cat83_addba":
        # ADDBA request: dialog token, parameters, timeout, starting sequence
        return [action(t, bytes([0x83, 0, 1, 0x02, 0x10, 0, 0, 0, 0]))]
    if name == "cat05_nbr_req":
        return [action(t, bytes([5, 4, 0x40]) + ie(0, SSID))]
    if name == "cat85_protected":
        # a CCMP header whose PN0 and PN1 read as category 0x85, action 4
        return [action(t, b"\x85\x04\x00\x20\x00\x00\x00\x00" + b"c" * 24, flags=PROTECTED)]
    if name == "cat85_ap_to_sta":
        return [action(t, NBR_REQ_85, to_ap=False)]
    if name == "cat84_public":
        return [action(t, bytes([0x84, 4, 0x40]) + ie(0, SSID))]
    if name == "cat85_broadcast":
        # address 1 and 3 broadcast
        return [action(t, NBR_REQ_85, a1=BC, a3=BC)]
    if name == "cat85_from_bssid":
        # sent by the BSSID to itself
        return [action(t, NBR_REQ_85, a2=AP)]
    return None

# Phase 5: FOURADDREAPOL, UNPROTDATARSN (run.sh turns dot11.ids.unprot_data on for unprot_*),
# RADARREPORT
VICTIM = dev(0x11)
# A Wi-Fi 7 station's MLD address, and a wired 802.1X supplicant behind a 4-address bridge
STA_MLD = dev(0x23)
WIRED_PC = dev(0x25)
# The IEEE 802.1X PAE group address, where wired supplicants send EAPOL
PAE_GROUP = b"\x01\x80\xc2\x00\x00\x03"
ORDER = 0x80

def snap(ethertype, oui_last=0):
    return b"\xaa\xaa\x03\x00\x00" + bytes([oui_last]) + struct.pack(">H", ethertype)

# PoC 08's body: EAPOL-Start, then 20 zero bytes and 88 8e
POC08_BODY = LLC_EAPOL + b"\x01\x01\x00\x00" + b"\x00" * 20 + b"\x88\x8e"
ARP_BODY = snap(0x0806) + b"\x00\x01\x08\x00\x06\x04\x00\x01" + CLIENT + b"\xc0\x00\x02\x0a" + ZERO + b"\xc0\x00\x02\x01"
IPV4_BODY = LLC_IP + b"\x45\x00\x00\x14" + b"\x00" * 16

# A 4-address data frame: QoS data unless fc says otherwise; address 1 the AP, 2 the sender,
# 3 the AP, 4 another client, as PoC 08 writes it (FC 88 03)
def data4(t, body, fc=0x88, a1=AP, a2=CLIENT, a3=AP, a4=VICTIM, flags=0, htc=False):
    qos = b"\x00\x00" if fc & 0x80 else b""
    return (t, hdr(fc, a1, a2, a3, TO_DS | FROM_DS | flags | (ORDER if htc else 0)) + a4 + qos +
            (b"\x00\x00\x00\x00" if htc else b"") + body)

# A station's earlier protected data frame to its AP, which maps it as the AP's client
def client_seen(t, src=VICTIM, bssid=AP):
    return data_to_ap(t - 1_000 * MS, b"\x01\x00\x00\x20\x00\x00\x00\x00" + b"c" * 24, src=src, bssid=bssid,
                      flags=PROTECTED)

def qos_data_to_ap(t, body):
    return (t, hdr(0x88, AP, CLIENT, BC, TO_DS) + b"\x00\x00" + body)

# A measurement report: dialog token, then a Measurement Report element with a basic report
# (token, mode, type, channel 52, start time, duration 16, map)
def measurement_report(category=0, action_code=1, radar_map=0x08):
    return bytes([category, action_code, 7]) + ie(39, bytes([1, 0, 0, 52]) + b"\x11" * 8 + b"\x10\x00" +
                                                  bytes([radar_map]))

def build_phase5(name, t):
    b = beacons(SSID, 0)
    # FOURADDREAPOL
    if name == "fouraddr_eapol_spoof":
        # the victim is the AP's client
        return b + [client_seen(t), data4(t, POC08_BODY)]
    if name == "fouraddr_eapol_mlo":
        # a multi-link station on this link, naming its MLD address, which is mapped as a client
        # of the other link's BSSID
        return b + [client_seen(t, src=STA_MLD, bssid=AP2), data4(t, POC08_BODY, a4=STA_MLD)]
    if name == "fouraddr_eapol_wired_supplicant":
        # a bridge relaying a wired PC's EAPOL to an authenticator at the AP's own address
        return b + [data4(t, POC08_BODY, a4=WIRED_PC)]
    if name == "fouraddr_eapol_zero_a4":
        return b + [data4(t, POC08_BODY, a4=ZERO)]
    if name == "fouraddr_eapol_group_a4":
        return b + [data4(t, POC08_BODY, a4=b"\x01\x00\x5e\x00\x00\x01")]
    if name == "fouraddr_eapol_tail":
        return b + [data4(t, POC08_BODY + b"\xdd")]
    if name == "fouraddr_eapol_cut_after_ethertype":
        return b + [cut(data4(t, POC08_BODY), len(POC08_BODY) - 8)]
    if name == "fouraddr_eapol_cut_in_ethertype":
        return b + [cut(data4(t, POC08_BODY), len(POC08_BODY) - 7)]
    if name == "fouraddr_eapol_nonqos":
        return b + [data4(t, POC08_BODY, fc=0x08)]
    if name == "fouraddr_eapol_htc":
        # +HTC: QoS Control, then 4 bytes of HT Control before the body
        return b + [data4(t, POC08_BODY, htc=True)]
    if name == "fouraddr_eapol_key_ack":
        # the message 3 shape EAPOLSTAINVALID looks for, in a 4-address frame
        return b + [data4(t, eapol_key(0x01ff, replay=0x10000, mic=b"\x00" * 16))]
    if name == "fouraddr_eapol_a4_eq_a2":
        # a WDS or 4-address client's own EAPOL
        return b + [data4(t, POC08_BODY, a4=CLIENT)]
    if name == "fouraddr_eapol_relay":
        # 802.1X passthrough over a WDS bridge: a wired supplicant's EAPOL to the PAE group
        return b + [data4(t, POC08_BODY, a3=PAE_GROUP)]
    if name == "fouraddr_eapol_group_ra":
        return b + [data4(t, POC08_BODY, a1=BC, a3=BC)]
    if name == "fouraddr_eapol_protected":
        # 02 --four-address: FC 88 43, a CCMP header, ciphertext that starts like EAPOL's LLC
        return b + [data4(t, b"\x01\x00\x00\x20\x00\x00\x00\x00" + POC08_BODY, flags=PROTECTED)]
    if name == "fouraddr_eapol_pn_llc":
        # a CCMP header whose bytes read as EAPOL's LLC/SNAP header, Protected set
        return b + [data4(t, LLC_EAPOL + b"c" * 24, flags=PROTECTED)]
    if name == "fouraddr_arp":
        return b + [data4(t, ARP_BODY)]
    if name == "fouraddr_eapol_null":
        # QoS null (subtype 12) carries no body
        return b + [data4(t, POC08_BODY, fc=0xc8)]

    # UNPROTDATARSN
    if name in ("unprot_arp_rsn", "unprot_arp_rsn_off"):
        return b + [data_to_ap(t, ARP_BODY)]
    if name == "unprot_arp_tail":
        return b + [data_to_ap(t, ARP_BODY + b"\xdd")]
    if name == "unprot_arp_cut_after_ethertype":
        return b + [cut(data_to_ap(t, ARP_BODY), len(ARP_BODY) - 8)]
    if name == "unprot_arp_cut_in_ethertype":
        return b + [cut(data_to_ap(t, ARP_BODY), len(ARP_BODY) - 7)]
    if name == "unprot_ipv4_qos":
        return b + [qos_data_to_ap(t, IPV4_BODY)]
    if name == "unprot_eapol":
        # EAPOL-Start
        return b + [data_to_ap(t, LLC_EAPOL + b"\x01\x01\x00\x00")]
    if name == "unprot_preauth":
        return b + [data_to_ap(t, snap(0x88c7) + b"\x01\x01\x00\x00")]
    if name == "unprot_tdls":
        # 802.11 encapsulation, TDLS payload type, setup request
        return b + [data_to_ap(t, snap(0x890d) + b"\x02\x0c\x00\x01")]
    if name == "unprot_null":
        # null data (subtype 4) with bytes after its header
        return b + [(t, hdr(0x48, AP, CLIENT, AP, TO_DS) + ARP_BODY)]
    if name == "unprot_arp_open_bss":
        return adv_beacons(SSID, b"") + [data_to_ap(t, ARP_BODY)]
    if name == "unprot_arp_probe_resp_only":
        return [adv_probe_resp(t - 10 * MS, SSID, PSK_BSS), data_to_ap(t, ARP_BODY)]
    if name == "unprot_arp_forged_open_probe_resp":
        # a probe response after the beacons changes nothing
        return b + [adv_probe_resp(t - 10 * MS, SSID, b""), data_to_ap(t, ARP_BODY)]
    if name == "unprot_protected_arp":
        # a CCMP header whose bytes read as an ARP LLC/SNAP header, Protected set
        return b + [data_to_ap(t, snap(0x0806) + b"c" * 28, flags=PROTECTED)]
    if name == "unprot_from_ap":
        return b + [data_from_ap(t, ARP_BODY)]
    if name == "unprot_later_fragment":
        # fragment 1 of a frame, whose body continues the first fragment's payload
        return b + [data_to_ap(t, ARP_BODY, frag=1)]
    if name == "unprot_frag_7900":
        # an unprotected first fragment over 7800 bytes: MTWIFIFRAG for its length too
        return b + [data_to_ap(t, LLC_IP + b"d" * (7900 - 24 - 8), flags=MORE_FRAG)]

    # RADARREPORT
    report = measurement_report()
    if name == "radar_report":
        return b + [action(t, report)]
    if name == "radar_report_tail":
        return b + [action(t, report + b"\xdd")]
    if name == "radar_report_cut_after_map":
        # captured to the map, sent with another element after it
        return b + [cut(action(t, report + ie(221, b"\x00\x11\x22\x33")), 6)]
    if name == "radar_report_cut_before_map":
        return b + [cut(action(t, report), 1)]
    if name == "radar_report_protected":
        # a CCMP header whose bytes read as a measurement report, Protected set
        return b + [action(t, report + b"c" * 8, flags=PROTECTED)]
    if name == "measurement_report_no_radar":
        return b + [action(t, measurement_report(radar_map=0x01))]
    if name == "radar_report_cat80":
        # the error-bit form, UNPROTROBUSTACTION's
        return b + [action(t, measurement_report(category=0x80))]
    if name == "radar_report_ap_to_sta":
        return b + [action(t, report, to_ap=False)]
    if name == "radar_report_broadcast":
        return b + [action(t, report, a1=BC, a3=BC)]
    if name == "radar_tpc_report":
        # the same element in a TPC report (action 3)
        return b + [action(t, measurement_report(action_code=3))]
    return None

# SAEOPENLOGIN (PiSKuit PoC 11 step 4, PoC 03, PoC 02): open system authentication, then an
# association request selecting SAE alone with no PMKID
SAE_CONFIRM = struct.pack("<H", 1) + b"c" * 32
PMKID = b"p" * 16

def rsn_pmkids(akms, caps, n):
    body = struct.pack("<H", 1) + b"\x00\x0f\xac\x04" + struct.pack("<H", 1) + b"\x00\x0f\xac\x04" + \
        struct.pack("<H", len(akms)) + b"".join(b"\x00\x0f\xac" + bytes([a]) for a in akms) + \
        struct.pack("<HH", caps, n) + PMKID * n
    return ie(48, body)

def auth_from_ap(t, alg, seq, status=0, body=b""):
    return (t, hdr(0xb0, CLIENT, AP, AP) + struct.pack("<HHH", alg, seq, status) + body)

# A whole SAE exchange from t: commits, then confirms, both ways
def sae_exchange(t, client=True, ap=True):
    out = []
    if client:
        out += [auth(t, 3, 1, SAE_COMMIT), auth(t + 4 * MS, 3, 2, SAE_CONFIRM)]
    if ap:
        out += [auth_from_ap(t + 2 * MS, 3, 1, body=SAE_COMMIT), auth_from_ap(t + 6 * MS, 3, 2, body=SAE_CONFIRM)]
    return out

# The PoC's request: capabilities 0x1431, listen interval 10, RSN {SAE} with MFP required
POC_CAPAB = 0x1431
POC_SAE_RSN = rsn_akms([AKM_SAE], MFPC | MFPR)

def assoc_ssid(t, ssid, elements, bssid=AP, capab=CAPABILITY, reassoc=False):
    fixed = struct.pack("<HH", capab, 10) + (bssid if reassoc else b"")
    return (t, hdr(0x20 if reassoc else 0x00, bssid, CLIENT, bssid) + fixed + ie(0, ssid) + RATES +
            ie(33, bytes([POWER_MIN, POWER_MAX])) + elements)

def build_sae_login(name, t):
    sae = adv_beacons(SSID, SAE_BSS)
    trans = adv_beacons(SSID, TRANS_BSS)
    open_auth = auth(t - 2 * MS, 0, 1, b"")
    open_ok = auth_from_ap(t - MS, 0, 2)
    poc_req = assoc_ssid(t, SSID, POC_SAE_RSN, capab=POC_CAPAB)
    # Positive
    if name == "sae_open_login":
        # PoC 11 step 4 and PoC 03: WPA3-only, high
        return sae + [open_auth, open_ok, poc_req]
    if name == "sae_open_login_poc11":
        # step 2's commit with the client's address and the AP's answer, then the login
        return sae + [auth(t - 1_500 * MS, 3, 1, SAE_COMMIT), auth_from_ap(t - 1_498 * MS, 3, 1, body=SAE_COMMIT),
                      open_auth, open_ok, poc_req]
    if name == "sae_open_login_after_victim_sae":
        # the victim's own SAE login before the attacker's open authentication
        return sae + sae_exchange(t - 2_000 * MS) + [assoc_ssid(t - 1_990 * MS, SSID, POC_SAE_RSN),
                                                     open_auth, open_ok, poc_req]
    if name == "sae_open_login_transition":
        return trans + [open_auth, open_ok, assoc_ssid(t, SSID, rsn_akms([AKM_SAE], MFPC))]
    if name == "sae_open_login_reassoc":
        return sae + [open_auth, open_ok, assoc_ssid(t, SSID, POC_SAE_RSN, reassoc=True)]
    if name == "sae_open_login_sae_ext":
        return adv_beacons(SSID, rsn_akms([AKM_SAE_EXT], MFPC | MFPR)) + \
            [open_auth, open_ok, assoc_ssid(t, SSID, rsn_akms([AKM_SAE_EXT], MFPC | MFPR))]
    if name == "sae_open_login_pmkid0":
        # a PMKID count of 0 names no PMKID
        return sae + [open_auth, open_ok, assoc_ssid(t, SSID, rsn_pmkids([AKM_SAE], MFPC | MFPR, 0))]
    if name == "sae_open_login_window_edge":
        return sae + [auth(t - 3_000 * MS, 0, 1, b""), poc_req]
    if name == "sae_open_login_cut_after_rsn":
        # captured short inside an element after a whole RSN element, whose PMKID count is absent
        return sae + [open_auth, open_ok, cut(assoc_ssid(t, SSID, POC_SAE_RSN + EXT_CAPS), 4)]
    if name == "sae_open_login_poc02_default":
        # PoC 02's default primer RSN {SAE} capabilities 0: SAEASSOCNOMFP too, never MULTIAKMASSOC
        return sae + [open_auth, open_ok, assoc_ssid(t, SSID, SAE_CAPS0)]
    if name == "sae_open_login_poc02_transition":
        # PoC 02's transition primer {PSK, SAE} capabilities 0 (MULTIAKMASSOC), then its third
        # frame RSN {SAE, MFP} with WPS, which is the login
        return trans + [auth(t - 30 * MS, 0, 1, b""), assoc_ssid(t - 20 * MS, SSID, PSK_SAE_CAPS0),
                        assoc_ssid(t, SSID, POC_SAE_RSN + WPS_SHORT)]
    # Negative
    if name == "sae_login_normal":
        return sae + sae_exchange(t - 20 * MS) + [poc_req]
    if name == "sae_login_pmksa":
        # PMKSA caching: open authentication and a request naming the PMKID
        return sae + [open_auth, open_ok, assoc_ssid(t, SSID, rsn_pmkids([AKM_SAE], MFPC | MFPR, 1))]
    if name == "sae_login_pmksa_fallback":
        # the AP refuses the PMKID; the SAE frames were missed; the final request has none
        return sae + [auth(t - 40 * MS, 0, 1, b""), assoc_ssid(t - 30 * MS, SSID, rsn_pmkids([AKM_SAE], MFPC | MFPR, 1)),
                      poc_req]
    if name == "sae_open_login_ap_commit_only":
        # an AP commit alone (a refused or forged commit) doesn't count
        return sae + [open_auth, auth_from_ap(t - MS, 3, 1, body=SAE_COMMIT), poc_req]
    if name == "sae_open_login_ap_confirm_refused":
        # nor does an AP confirm with a failure status
        return sae + [open_auth, auth_from_ap(t - MS, 3, 2, 1, SAE_CONFIRM), poc_req]
    if name == "sae_open_login_retry":
        # the request repeated in the window answers the same open authentication
        return sae + [open_auth, open_ok, poc_req, assoc_ssid(t + 1_500 * MS, SSID, POC_SAE_RSN, capab=POC_CAPAB),
                      assoc_ssid(t + 2_900 * MS, SSID, POC_SAE_RSN, capab=POC_CAPAB)]
    if name == "sae_open_login_rsn_stray_byte":
        # a stray byte where the PMKID count goes: the AP reads no PMKID
        return sae + [open_auth, open_ok, assoc_ssid(t, SSID, ie(48, POC_SAE_RSN[2:] + b"\x00"))]
    if name == "sae_login_aud_stray_byte":
        # one stray byte after the capabilities, where a PMKID count would start
        rsn = ie(48, POC_SAE_RSN[2:] + b"\x00")
        return sae + [open_auth, open_ok, assoc_ssid(t, SSID, rsn, capab=POC_CAPAB)]
    if name == "sae_login_aud_forged_ap":
        # a forged AP-direction SAE commit the AP never receives
        return sae + [open_auth, auth_from_ap(t - 1_500, 3, 1, body=SAE_COMMIT), open_ok, poc_req]
    if name == "sae_login_aud_immediate":
        # PoC 11 immediate mode: forged commit, open auth, the AP answer lands after the open auth
        return sae + [auth(t - 5 * MS, 3, 1, SAE_COMMIT), open_auth,
                      auth_from_ap(t - 1_500, 3, 1, body=SAE_COMMIT), open_ok, poc_req]
    if name == "sae_login_aud_junk_alg":
        # an authentication frame with an unknown algorithm from the client between
        return sae + [open_auth, auth(t - 1_500, 0x1234, 1, b""), open_ok, poc_req]
    if name == "sae_login_ap_sae_only":
        # the client's commit and confirm were missed; the AP's successful confirm counts
        return sae + [auth(t - 40 * MS, 0, 1, b"")] + sae_exchange(t - 30 * MS, client=False) + [poc_req]
    if name == "sae_login_ft_sae":
        return adv_beacons(SSID, rsn_akms([AKM_FT_SAE], MFPC | MFPR), MDE) + \
            [ft_auth(t - 2 * MS, rsn_akms([AKM_FT_SAE], MFPC | MFPR) + MDE),
             assoc_ssid(t, SSID, rsn_akms([AKM_FT_SAE], MFPC | MFPR) + MDE, reassoc=True)]
    if name == "sae_login_dpp":
        return adv_beacons(SSID, rsn_suites([SUITE_DPP], MFPC | MFPR)) + \
            [open_auth, open_ok, assoc_ssid(t, SSID, rsn_suites([SUITE_DPP], MFPC | MFPR))]
    if name == "sae_login_open_refused":
        # open authentication refused (status 13), then SAE, then the request
        return sae + [auth(t - 50 * MS, 0, 1, b""), auth_from_ap(t - 49 * MS, 0, 2, 13)] + \
            sae_exchange(t - 30 * MS) + [poc_req]
    if name == "sae_login_ml":
        # an SAE login with a basic Multi-Link element
        return sae + sae_exchange(t - 20 * MS) + \
            [assoc_ssid(t, SSID, POC_SAE_RSN + ie(255, b"\x6b\x00\x00\x07" + dev(0x24)))]
    if name == "sae_login_late":
        return sae + [auth(t - 3_001 * MS, 0, 1, b""), poc_req]
    if name == "sae_login_no_beacon":
        return [open_auth, open_ok, poc_req]
    if name == "sae_login_psk_bss":
        return adv_beacons(SSID, PSK_BSS) + [open_auth, open_ok, poc_req]
    if name == "sae_login_not_to_bssid":
        return sae + [open_auth, open_ok, (t, hdr(0x00, dev(0x30), CLIENT, AP) + poc_req[1][24:])]
    if name == "sae_login_rsn_cut":
        # captured short inside the RSN element: nothing is judged
        return sae + [open_auth, open_ok, cut(poc_req, 1)]
    if name == "sae_login_two_akms":
        return sae + [open_auth, open_ok, assoc_ssid(t, SSID, rsn_akms([AKM_SAE, AKM_SAE_EXT], MFPC | MFPR))]
    return None

# ASSOCSSIDMISMATCH (PiSKuit PoC 12): an association request to one BSSID of an AP naming an SSID
# it never named, from the address of a client of another BSSID
OTHER_SSID = b"guest-net"
HOSTED = dev(0x03)

def mbssid_ie(profiles):
    # nontransmitted profiles (ssid, index), max BSSID indicator 2
    body = b""
    for ssid, idx in profiles:
        prof = b"\x53\x02\x11\x04" + ie(0, ssid) + b"\x55\x03" + bytes([idx, 1, 0])
        body += b"\x00" + bytes([len(prof)]) + prof
    return ie(71, b"\x02" + body)

def mb_beacons(profiles, count=20):
    out = []
    for i in range(count):
        t = i * 102_400
        body = struct.pack("<QHH", 50_000_000 + t, 100, CAPABILITY) + ie(0, SSID) + RATES + ie(3, b"\x06") + \
            rsn_ie(MFPC) + ht_op() + mbssid_ie(profiles)
        out.append((t, hdr(0x80, BC, AP, AP) + body))
    return out

# An S1G beacon (extension frame, subtype 1) with an SSID element and no compressed SSID
def s1g_beacons(ssid, count=20):
    out = []
    for i in range(count):
        t = i * 102_400
        out.append((t, b"\x1c\x00" + b"\x00\x00" + AP + struct.pack("<IB", t, 0) + ie(0, ssid) +
                    rsn_akms([AKM_SAE], MFPC | MFPR)))
    return out

def build_ssid_mismatch(name, t):
    # the target BSSID names guest-net; the client's own network test-net is AP2's
    guest = beacons(OTHER_SSID, MFPC)
    home = beacons(SSID, MFPC, src=AP2)
    seen = data_to_ap(t - 500 * MS, b"\x01\x00\x00\x20\x00\x00\x00\x00" + b"c" * 24, bssid=AP2, flags=PROTECTED)
    poc = assoc_ssid(t, b"x", rsn_ie(0) + ie(45, b"\x00" * 26), capab=POC_CAPAB)
    # Positive
    if name == "ssid_mismatch":
        # PoC 12: one request to the other BSSID with a client of the first
        return guest + home + [seen, poc]
    if name == "ssid_mismatch_own_ssid":
        # the client's own network's SSID, to the other BSSID
        return guest + home + [seen, assoc_ssid(t, SSID, rsn_ie(MFPC))]
    if name == "ssid_mismatch_reassoc":
        return guest + [assoc_ssid(t, b"x", rsn_ie(MFPC), reassoc=True)]
    if name == "ssid_mismatch_hidden_named":
        # hidden beacons, a probe response naming the SSID
        return beacons(b"", MFPC) + [probe_resp(t - 100 * MS, SSID, MFPC), assoc_ssid(t, b"x", rsn_ie(MFPC))]
    if name == "ssid_mismatch_cut":
        # captured short inside the last element; the SSID element was whole
        return guest + [cut(assoc_ssid(t, b"x", rsn_ie(MFPC) + EXT_CAPS), 4)]
    if name == "ssid_mismatch_bad_tail":
        # an element overrunning the frame after the SSID: the IE tag dissector gives up, the
        # AP and the walk read the SSID anyway
        return guest + [assoc_ssid(t, b"x", rsn_ie(MFPC) + b"\xdd\x40\x00\x50")]
    if name == "ssid_mismatch_mbssid":
        # a wrong SSID to a nontransmitted BSSID
        return mb_beacons([(OTHER_SSID, 2)]) + [assoc_ssid(t, b"x", rsn_ie(MFPC), bssid=HOSTED)]
    if name == "ssid_empty_request":
        return guest + [assoc_ssid(t, b"", rsn_ie(MFPC))]
    if name == "ssid_nul_request":
        return guest + [assoc_ssid(t, b"\x00" * 9, rsn_ie(MFPC))]
    if name == "ssid_aud_long_ssid":
        return guest + [assoc_ssid(t, b"x" * 33, rsn_ie(MFPC))]
    if name == "ssid_missing":
        # no SSID element at all
        req = assoc_ssid(t, OTHER_SSID, rsn_ie(MFPC))
        ssid_at = 24 + 4
        return guest + [(t, req[1][:ssid_at] + req[1][ssid_at + 2 + len(OTHER_SSID):])]
    if name == "ssid_aud_dup_ssid":
        # the known SSID first, the forged one second (a last-wins parser acts on "x")
        return guest + [assoc_ssid(t, OTHER_SSID, ie(0, b"x") + rsn_ie(MFPC))]
    if name == "ssid_dup_first_unknown":
        # the forged SSID first, the known one last
        return guest + [assoc_ssid(t, b"x", ie(0, b"y") + ie(0, OTHER_SSID) + rsn_ie(MFPC))]
    if name == "ssid_aud_hostile_ssid":
        return guest + [assoc_ssid(t, b'a"b\\c\x00\x01\x1b[31m\xff\xfe<i>%s{}', rsn_ie(MFPC))]
    if name == "ssid_aud_full_map":
        # forged probe responses from the BSSID fill its SSID list once, then the PoC request
        flood = [probe_resp(t - 1_000 * MS + i * MS, b"junk-%03d" % i, MFPC) for i in range(140)]
        return guest + flood + [assoc_ssid(t, b"x", rsn_ie(MFPC))]
    if name == "ssid_empty_last":
        # a named but unknown SSID first, an empty one last: the first decides
        return guest + [assoc_ssid(t, b"x", rsn_ie(MFPC) + ie(0, b""))]
    # Negative
    if name == "ssid_match":
        return guest + home + [seen, assoc_ssid(t, OTHER_SSID, rsn_ie(MFPC))]
    if name == "ssid_roam":
        # a roaming client: the same SSID at a second BSSID
        return beacons(SSID, MFPC) + home + [seen, assoc_ssid(t, SSID, rsn_ie(MFPC), reassoc=True)]
    if name == "ssid_hidden_unnamed":
        # hidden beacons only: nothing names an SSID
        return beacons(b"", MFPC) + [assoc_ssid(t, b"x", rsn_ie(MFPC))]
    if name == "ssid_probe_resp_only_match":
        # the beacons name test-net; only a probe response names guest-net
        return beacons(SSID, MFPC) + [probe_resp(t - 100 * MS, OTHER_SSID, MFPC),
                                      assoc_ssid(t, OTHER_SSID, rsn_ie(MFPC))]
    if name == "ssid_multi_ssid":
        # one BSSID beaconing two SSIDs
        return beacons(SSID, MFPC, 10) + beacons(OTHER_SSID, MFPC, 10, start=1_000 * MS) + \
            [assoc_ssid(t, SSID, rsn_ie(MFPC))]
    if name == "ssid_mbssid_match":
        return mb_beacons([(OTHER_SSID, 2)]) + [assoc_ssid(t, OTHER_SSID, rsn_ie(MFPC), bssid=HOSTED)]
    if name == "ssid_s1g":
        # S1G beacons never set the profile, so an S1G BSS isn't checked
        return s1g_beacons(b"halow-net") + [assoc_ssid(t, b"x", POC_SAE_RSN)]
    if name == "ssid_no_beacon":
        return [probe_resp(t - 100 * MS, SSID, MFPC), assoc_ssid(t, b"x", rsn_ie(MFPC))]
    if name == "ssid_dup_known":
        # the known SSID twice, an unknown one between: only the first and last are read
        return guest + [assoc_ssid(t, OTHER_SSID, ie(0, b"x") + ie(0, OTHER_SSID) + rsn_ie(MFPC))]
    if name == "ssid_missing_bad_tail":
        # no SSID element before an overrunning one: the AP may read one the walk can't
        req = assoc_ssid(t, OTHER_SSID, rsn_ie(MFPC) + b"\xdd\x40\x00\x50")
        ssid_at = 24 + 4
        return guest + [(t, req[1][:ssid_at] + req[1][ssid_at + 2 + len(OTHER_SSID):])]
    if name == "ssid_aud_trailing_zero":
        # a correct request whose capture ends in two zero bytes (padding, or an FCS starting 00 00)
        return guest + [assoc_ssid(t, OTHER_SSID, rsn_ie(MFPC) + b"\x00\x00")]
    if name == "ssid_full_map_evicted":
        # with dot11.ssids.max_per_device=2, a third SSID 70 s later evicts the idle first one,
        # which a request then names
        late = 70_000 * MS
        return beacons(OTHER_SSID, MFPC, 5) + beacons(SSID, MFPC, 5, start=600 * MS) + \
            beacons(b"third-net", MFPC, 5, start=late) + [assoc_ssid(late + 1_000 * MS, OTHER_SSID, rsn_ie(MFPC))]
    if name == "ssid_full_map":
        # the BSSID beacons more SSIDs than dot11.ssids.max_per_device (2 here) keeps, then a
        # request names the one left out
        return beacons(OTHER_SSID, MFPC, 5) + beacons(SSID, MFPC, 5, start=600 * MS) + \
            beacons(b"third-net", MFPC, 5, start=1_200 * MS) + [assoc_ssid(t, b"third-net", rsn_ie(MFPC))]
    if name == "ssid_not_to_bssid":
        return guest + [(t, hdr(0x00, dev(0x30), CLIENT, AP) + poc[1][24:])]
    return None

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
    if name in ("wnm_26_badfcs", "wnm_26_radiotap"):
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

    frames = build_unprot_robust_action(name, t)
    if frames is not None:
        return beacons(SSID, 0) + frames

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
        # (4): elements only, ending in FILS Wrapped Data; to a network offering FILS
        return adv_beacons(SSID, RSN_FILS) + [
            auth(t, 5, 1, struct.pack("<H", 19) + NOT_ELEMENTS + RSN_FILS + FILS_NONCE + FILS_SESSION),
            auth(t + MS, 6, 1, struct.pack("<H", 19) + NOT_ELEMENTS + RSN_FILS + FILS_NONCE + FILS_SESSION),
            auth(t + 2 * MS, 4, 1, RSN_FILS + FILS_NONCE + FILS_SESSION + ie(255, b"\x08" + b"w" * 40))]
    if name == "fils_assoc":
        return beacons(SSID, 0) + [assoc_req(t, 0, FILS_SESSION + FILS_CIPHERTEXT, rsn=RSN_FILS)]
    if name == "fils_session_first":
        # a FILS Session element in front of a PSK association request hides nothing after it
        return beacons(SSID, 0) + [assoc_req(t, 0, owe_dh(19, 197), rsn=FILS_SESSION + rsn_ie(0))]
    if name == "sae_auth":
        # SAE commit (group, scalar, element), SAE confirm (send-confirm, confirm), and PASN (7),
        # to a network offering SAE
        return adv_beacons(SSID, SAE_BSS) + [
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

    for builder in (build_assoc_checks, build_client_removal, build_sae_nomfp, build_phase5, build_multi_akm,
                    build_owe_point, build_sae_login, build_ssid_mismatch):
        frames = builder(name, t)
        if frames is not None:
            return frames
    raise SystemExit("unknown scenario " + name)

# Version 0, length 9, present: flags
def radiotap(flags):
    return struct.pack("<BBHIB", 0, 0, 9, 0x02, flags)

# Scenarios replayed from two capture sources, and the frames of the second
SECOND_SOURCE = {"owe_two_sources": "owe_two_sources_b"}

def write(name, outdir, path=None):
    if path is None and name in SECOND_SOURCE:
        write(SECOND_SOURCE[name], outdir, "%s/%s-b.pcap" % (outdir, name))
    frames = sorted(build(name), key=lambda f: f[0])
    rt = RADIOTAP_FLAGS.get(name)
    with open(path or "%s/%s.pcap" % (outdir, name), "wb") as f:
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
