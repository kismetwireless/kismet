# Synthetic pcaps for device names from DHCP: an Ethernet capture (DLT 1) of client DHCP and
# DHCPv6 messages, and a raw 802.11 capture (DLT 105) of an open AP with clients sending DHCP
# DISCOVERs, plus a second 802.11 capture of frames that must be handled after the first
# (replayed throttled).  Every address is synthetic: MACs 02:xx or 00:00:5e:00:53:xx, IPv4
# 192.0.2/24, IPv6 fe80::/64, names generic or under example.com.
#
# Usage: name_pcaps.py <wire.pcap> <wifi.pcap> <wifi-late.pcap> <manifest.json>
#
# The manifest gives, per MAC and phy, the name expected with DHCP naming on and off and
# whether it comes from DHCP (check_names.py), plus the wire frames for check_tshark.py.
import hashlib, hmac, json, os, struct, sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "ethernet"))
from eth_pcaps import (mac, macs, eth, udp4, udp, ipv6, l4sum6, dhcp4, dhcp6, dns_name,  # noqa: E402
        client_id, duid_llt, info, PRL, BC, SERVER, T0)

# Far past the server clock, still a 32-bit pcap time
FUTURE = 2_100_000_000
SSID = b"dhcp-name-test"
AP = mac("02:00:00:00:a0:01")

class pcap:
    def __init__(self, path, dlt):
        self.f = open(path, "wb")
        self.f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, dlt))
        self.t = 0
        self.frames = []

    # t: absolute seconds for this frame alone; the running clock doesn't move
    def add(self, frame, info=None, t=None):
        if t is None:
            sec, usec = T0 + self.t // 1000000, self.t % 1000000
            self.t += 1000
        else:
            sec, usec = t, 0
        self.f.write(struct.pack("<IIII", sec, usec, len(frame), len(frame)))
        self.f.write(frame)
        self.frames.append(info or {})

    def skip(self, seconds):
        self.t += seconds * 1000000

    def close(self):
        self.f.close()

expect = {"wired": {}, "wifi": {}}

def want(phy, m, on, off=None, dhcp=True, absent=False):
    expect[phy][macs(m).upper()] = {"on": on, "off": off, "dhcp": dhcp and on is not None, "absent": absent}

def fqdn81(name): return b"\x05\x00\x00" + dns_name(name)

def fqdn39(name): return b"\x01" + dns_name(name)

xid = [0x7000]

def next_xid():
    xid[0] += 1
    return xid[0]

def request(m, opts, chaddr=None, hostile=False):
    chaddr = chaddr or m
    host = [d for c, d in opts if c == 12]
    i = info(m, BC, dhcp_type=3, hostile=hostile)
    if host and not hostile:
        i["dhcp_hostname"] = host[0].decode()
    return eth(BC, m, 0x0800, udp4("0.0.0.0", "255.255.255.255", 68, 67,
            dhcp4(1, 3, next_xid(), chaddr, [(61, client_id(chaddr))] + opts + [(55, PRL)]))), i

def solicit(m, fqdn):
    v6 = "fe80::ff:fe00:%02x%02x" % (m[4], m[5])
    s6 = lambda p, s: l4sum6(v6, "ff02::1:2", p, s)
    o6 = [(1, duid_llt(m)), (39, fqdn39(fqdn))]
    return eth(mac("33:33:00:01:00:02"), m, 0x86dd,
            ipv6(v6, "ff02::1:2", 17, udp(546, 547, dhcp6(1, next_xid(), o6), s6))), \
        info(m, dhcpv6_type=1, dhcpv6_fqdn=fqdn)

def wired(path):
    o = pcap(path, 1)
    w = lambda n: mac("02:00:00:00:d0:%02x" % n)
    add = lambda f_i, t=None: o.add(f_i[0], f_i[1], t)

    add(request(w(1), [(12, b"laptop")]))
    want("wired", w(1), "laptop")
    add(request(w(2), [(81, fqdn81("desk.example.com"))]))
    want("wired", w(2), "desk")
    add(solicit(w(3), "v6host.example.com"))
    want("wired", w(3), "v6host")
    add(request(w(4), [(12, b"alpha"), (81, fqdn81("beta.example.com"))]))
    want("wired", w(4), "alpha")
    # The hostname is used whole, dots and all; an FQDN gives its first label
    add(request(w(12), [(12, b"laptop.corp")]))
    want("wired", w(12), "laptop.corp")
    add(request(w(0x1b), [(12, b"Mr. Smith's PC")]))
    want("wired", w(0x1b), "Mr. Smith's PC")
    add(request(w(0x1c), [(81, fqdn81("laptop.example.com"))]))
    want("wired", w(0x1c), "laptop")

    # Newest message wins; an older-dated one arriving later doesn't
    add(request(w(5), [(12, b"first")]))
    o.skip(5)
    add(request(w(5), [(12, b"second")]))
    add(request(w(6), [(12, b"newer")]))
    add(request(w(6), [(12, b"older")]), t=T0 + 1)
    want("wired", w(5), "second")
    want("wired", w(6), "newer")

    # Future-dated messages never name
    add(request(w(7), [(12, b"future")]), t=FUTURE)
    want("wired", w(7), None)
    add(request(w(8), [(12, b"present")]))
    add(request(w(8), [(12, b"future2")]), t=FUTURE)
    want("wired", w(8), "present")

    # Lengths: 64 bytes is the most; a longer hostname falls back to the FQDN
    add(request(w(9), [(12, b"a" * 64)]))
    want("wired", w(9), "a" * 64)
    add(request(w(10), [(12, b"b" * 65), (81, fqdn81("fallback.example.com"))]))
    want("wired", w(10), "fallback")
    add(request(w(11), [(12, b"c" * 65)]))
    want("wired", w(11), None)

    # The same name in another case keeps the first spelling
    add(request(w(13), [(12, b"Mixed")]))
    o.skip(1)
    add(request(w(13), [(12, b"MIXED")]))
    want("wired", w(13), "Mixed")

    # A message for another client (chaddr isn't the sender) names nobody
    add(request(w(14), [(12, b"spoof")], chaddr=w(15)))
    want("wired", w(14), None)
    want("wired", w(15), None, absent=True)

    # A server's ACK carrying a hostname names neither side
    add(request(w(16), []))
    ack = dhcp4(2, 5, next_xid(), w(16), [(54, bytes([192, 0, 2, 1])), (12, b"srvname")], yiaddr="192.0.2.50")
    o.add(eth(BC, SERVER, 0x0800, udp4("192.0.2.1", "255.255.255.255", 67, 68, ack)),
            info(SERVER, BC, dhcp_type=5, dhcp_hostname="srvname"))
    want("wired", w(16), None)
    want("wired", SERVER, None)

    # Printable names with characters every output must escape, spaces and UTF-8
    printable = [b'quote"name\\slash', b"<tag>&amp;]]>'", b"=cmd|' /C calc'!A0", b"Living Room TV",
            "café".encode(), "\U0001f600 台式".encode(), b"+plus", b"@at", b"-minus"]
    for i, n in enumerate(printable):
        m = w(0x40 + i)
        add(request(m, [(12, n)], hostile=True))
        want("wired", m, n.decode())

    # Refused: blanks, controls, invalid UTF-8, bidi, invisible, private use, replacement
    refused = [b"   ", " ".encode(), b"ctl\x01\x07name", b"bad\xff\xfe", b"\x01name\x02hidden\x03",
            b"\x00nul-first", b"multi\x00nul", b"\xc0\xafx", b"\xe0\x80\xafx", b"\xf4\x90\x80\x80x",
            "abc‮def".encode(), "a​b".encode(), "﻿bom".encode(), b"esc\x1b[31mred",
            b"tab\tname", b"del\x7fname", "c1\u0085".encode(), "x".encode(), "a�".encode(),
            "\U000e0041x".encode(), "aㅤ".encode()]
    for i, n in enumerate(refused):
        m = w(0x80 + i)
        add(request(m, [(12, n)], hostile=True))
        want("wired", m, None)

    # Dual stack: the v4 hostname and the v6 FQDN label agree; a later v4 name replaces a v6 one
    add(request(w(0x19), [(12, b"dual")]))
    add(solicit(w(0x19), "dual.example.com"))
    want("wired", w(0x19), "dual")
    add(solicit(w(0x1a), "v6first.example.com"))
    o.skip(1)
    add(request(w(0x1a), [(12, b"v4later")]))
    want("wired", w(0x1a), "v4later")

    o.close()
    return o.frames

# Raw 802.11 (DLT 105)
def ie(eid, data): return bytes([eid, len(data)]) + data

RATES = ie(1, bytes([0x82, 0x84, 0x8b, 0x96, 0x0c, 0x12, 0x18, 0x24]))
SNAP_IP = b"\xaa\xaa\x03\x00\x00\x00\x08\x00"

def hdr(fc0, fc1, a1, a2, a3, seq):
    return struct.pack("<BBH6s6s6sH", fc0, fc1, 0, a1, a2, a3, (seq & 0xfff) << 4)

def beacon(bssid, ssid, seq, extra=b""):
    body = struct.pack("<QHH", seq * 102400, 100, 0x0001) + ie(0, ssid) + RATES + ie(3, b"\x06") + extra
    return hdr(0x80, 0, BC, bssid, bssid, seq) + body

# AES-128 encryption, enough for the AirMAX vendor IE (the build image has no crypto module)
def _rotl8(x, n): return ((x << n) | (x >> (8 - n))) & 0xff

def _xtime(a): return ((a << 1) ^ 0x1b) & 0xff if a & 0x80 else a << 1

def _sbox():
    box = [0x63] * 256
    p = q = 1
    while True:
        p = (p ^ (p << 1) ^ (0x1b if p & 0x80 else 0)) & 0xff
        q ^= q << 1
        q ^= q << 2
        q ^= q << 4
        q &= 0xff
        if q & 0x80:
            q ^= 0x09
        box[p] = q ^ _rotl8(q, 1) ^ _rotl8(q, 2) ^ _rotl8(q, 3) ^ _rotl8(q, 4) ^ 0x63
        if p == 1:
            return box

SBOX = _sbox()

def aes128_ecb(key, data):
    w = [list(key[i:i + 4]) for i in range(0, 16, 4)]
    rcon = 1
    for i in range(4, 44):
        t = list(w[i - 1])
        if i % 4 == 0:
            t = [SBOX[b] for b in t[1:] + t[:1]]
            t[0] ^= rcon
            rcon = _xtime(rcon)
        w.append([a ^ b for a, b in zip(w[i - 4], t)])
    rk = [sum(w[r * 4:r * 4 + 4], []) for r in range(11)]
    out = b""
    for o in range(0, len(data), 16):
        s = [b ^ k for b, k in zip(data[o:o + 16], rk[0])]
        for r in range(1, 11):
            s = [SBOX[b] for b in s]
            s = [s[((c + row) % 4) * 4 + row] for c in range(4) for row in range(4)]
            if r != 10:
                m = []
                for c in range(4):
                    a = s[c * 4:c * 4 + 4]
                    t = a[0] ^ a[1] ^ a[2] ^ a[3]
                    m += [a[i] ^ t ^ _xtime(a[i] ^ a[(i + 1) % 4]) for i in range(4)]
                s = m
            s = [b ^ k for b, k in zip(s, rk[r])]
        out += bytes(s)
    return out

# FIPS-197 appendix C.1
assert aes128_ecb(bytes(range(16)), bytes.fromhex("00112233445566778899aabbccddeeff")) == \
    bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a")

# AirMAX AC beacon IE (version 1, untagged radio name), AES keyed with HMAC-SHA1(dst, src)[:16]
def airmax_ie(src, radioname, dst=BC):
    pt = struct.pack(">H", 1) + src + src + struct.pack(">II", 0, 0) + bytes([len(radioname)]) + radioname
    pt += b"\x00" * (-len(pt) % 16)
    ct = aes128_ecb(hmac.new(dst, src, hashlib.sha1).digest()[:16], pt)
    return ie(221, b"\x00\x27\x22\xff\xff\xff\x02\x01" + struct.pack(">H", len(ct)) + ct)

def owe_ie(bssid, ssid): return ie(221, b"\x50\x6f\x9a\x1c" + bssid + bytes([len(ssid)]) + ssid)

def assoc_req(src, seq):
    return hdr(0x00, 0, AP, src, AP, seq) + struct.pack("<HH", 0x0001, 10) + ie(0, SSID) + RATES

def discover(src, name, seq, chaddr=None, dst=BC, msgtype=1):
    d = dhcp4(1, msgtype, next_xid(), chaddr or src, [(12, name), (55, PRL)])
    return hdr(0x08, 0x01, AP, src, dst, seq) + SNAP_IP + udp4("0.0.0.0", "255.255.255.255", 68, 67, d)

LATE_FILLER = 20

def wifi(path, late_path):
    o = pcap(path, 105)
    seq = [0]

    def nseq():
        seq[0] += 1
        return seq[0]

    c = lambda n: mac("02:00:00:00:c0:%02x" % n)
    o.add(beacon(AP, SSID, nseq()))
    want("wifi", AP, SSID.decode(), SSID.decode(), dhcp=False)

    def client(n, name, **kw):
        o.add(assoc_req(c(n), nseq()))
        o.add(discover(c(n), name, nseq(), **kw))

    client(1, b"phone-one")
    want("wifi", c(1), "phone-one")
    client(2, b"notmine", chaddr=c(0x22))
    want("wifi", c(2), None)
    client(3, "abc‮def".encode())
    want("wifi", c(3), None)
    client(4, b"first-w")
    client(5, b"tablet.home")
    want("wifi", c(5), "tablet.home")
    client(9, b"Mr. Smith's PC")
    want("wifi", c(9), "Mr. Smith's PC")
    client(7, b'q"uote\\back')
    want("wifi", c(7), 'q"uote\\back')
    # Printable names the KML and GPX exports (Wi-Fi devices only) must escape
    for i, n in enumerate([b"<tag>&amp;]]>'", "café".encode(), "\U0001f600 台式".encode(),
            b"=cmd|' /C calc'!A0"]):
        client(0x10 + i, n)
        want("wifi", c(0x10 + i), n.decode())
    # A unicast DISCOVER and a broadcast REQUEST aren't read
    client(0x0b, b"unicast", dst=SERVER)
    want("wifi", c(0x0b), None)
    client(0x0c, b"request", msgtype=3)
    want("wifi", c(0x0c), None)

    o.add(assoc_req(c(6), nseq()))
    o.add(discover(c(6), b"wfuture", nseq()), t=FUTURE)
    want("wifi", c(6), None)

    o.skip(2)
    o.add(discover(c(4), b"second-w", nseq()))
    want("wifi", c(4), "second-w")

    # Clients named here start beaconing in the late capture
    client(8, b"hotspot-dhcp")
    client(0x0a, b"hidden-hs")
    client(0x0d, b"nul-hs")
    client(0x20, b"owe-dhcp")
    client(0x21, b"mesh-dhcp")
    client(0x23, b"airmax-dhcp")
    # An AP; its own DISCOVER comes in the late capture
    o.add(beacon(c(0x24), b"", nseq()))

    o.close()

    # Frames that must follow the ones above.  Packet threads are picked per frame, so a beacon
    # and a DISCOVER from one capture can be handled in either order; this capture is replayed
    # throttled (run.sh: pps=10) behind LATE_FILLER beacons, seconds after the first one ends.
    late = pcap(late_path, 105)
    late.skip(10)
    for _ in range(LATE_FILLER):
        late.add(beacon(AP, SSID, nseq()))

    # A client that starts beaconing takes its SSID, OWE transition SSID, mesh ID or AirMAX radio
    # name as its name; a hidden SSID (empty or NUL-filled) isn't a name and leaves the DHCP name
    late.add(beacon(c(8), b"hotspot-ssid", nseq()))
    want("wifi", c(8), "hotspot-ssid", "hotspot-ssid", dhcp=False)
    late.add(beacon(c(0x0a), b"", nseq()))
    want("wifi", c(0x0a), "hidden-hs")
    late.add(beacon(c(0x0d), b"\x00" * 8, nseq()))
    want("wifi", c(0x0d), "nul-hs")
    late.add(beacon(c(0x20), b"", nseq(), extra=owe_ie(mac("02:00:00:00:a0:20"), b"owe-ssid")))
    want("wifi", c(0x20), "owe-ssid", "owe-ssid", dhcp=False)
    late.add(beacon(c(0x21), b"", nseq(), extra=ie(114, b"mesh-id")))
    want("wifi", c(0x21), "mesh-id", "mesh-id", dhcp=False)
    late.add(beacon(c(0x23), b"", nseq(), extra=airmax_ie(c(0x23), b"airmax-radio")))
    want("wifi", c(0x23), "airmax-radio", "airmax-radio", dhcp=False)

    # An AP sending a DISCOVER of its own isn't named from it
    late.add(discover(c(0x24), b"ap-dhcp", nseq()))
    want("wifi", c(0x24), None)

    late.close()

def main():
    if len(sys.argv) != 5:
        sys.exit("usage: name_pcaps.py <wire.pcap> <wifi.pcap> <wifi-late.pcap> <manifest.json>")
    frames = wired(sys.argv[1])
    wifi(sys.argv[2], sys.argv[3])
    with open(sys.argv[4], "w") as f:
        json.dump({"dlt": 1, "frames": frames, "expect": expect}, f, indent=1)

if __name__ == "__main__":
    main()
