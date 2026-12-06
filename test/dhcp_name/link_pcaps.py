# Synthetic pcaps for Wi-Fi devices taking the DHCP name of the Ethernet device linked to them
# (entity.names.enabled): Ethernet (DLT 1) and raw 802.11 (DLT 105) captures, each with a second
# capture of frames that must come after the names are inherited (replayed throttled behind
# filler frames), and a pair for the run where the Ethernet record expires.  Every address is
# synthetic: MACs 02:xx or 00:00:5e:00:53:xx, IPv4 192.0.2/24 and 198.51.100/24, generic names.
#
# Usage: link_pcaps.py <outdir>
# writes wire.pcap wifi.pcap wire-late.pcap wifi-late.pcap expire-wire.pcap expire-wifi.pcap
# and manifest.json: per Wi-Fi MAC the link's expected confidence and kind, and the name and
# name source expected with entity.names.enabled on and off, a name it must have shown on the
# way (ever), and a user name the runner sets.  check_link_names.py reads it.
import json, os, struct, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "ethernet"))
from eth_pcaps import mac, macs, eth, udp4, arp, BC, T0  # noqa: E402
from name_pcaps import pcap, beacon, hdr, assoc_req, discover, request, AP, SSID, SNAP_IP  # noqa: E402

# Frames ahead of the late ones at pps=10 (link_run.sh): the late frames come about 6 s after
# the first captures, after the linking passes that inherit the names
LATE_FILLER = 60
FILLER = mac("02:00:00:00:9f:01")
WIRED_T = T0 + 100

seq = [0]

def nseq():
    seq[0] += 1
    return seq[0]

def assoc_resp(dst, aid):
    return hdr(0x10, 0, dst, AP, AP, nseq()) + struct.pack("<HHH", 0x0001, 0, 0xc000 | aid) + bytes([1, 1, 0x82])

def to_ds(src, ip):
    return hdr(0x08, 0x01, AP, src, BC, nseq()) + SNAP_IP + udp4(ip, "192.0.2.255", 40000, 9, b"link")

def from_ds(src, dst, ip_src, ip_dst):
    return hdr(0x08, 0x02, dst, AP, src, nseq()) + SNAP_IP + udp4(ip_src, ip_dst, 9, 40000, b"bridged")

def wire_arp(m, ip):
    return eth(BC, m, 0x0806, arp(2, m, ip, BC, ip))

def wire_name(o, m, name, t=WIRED_T):
    frame, i = request(m, [(12, name)])
    o.add(frame, i, t)

expect = {}
aid = [0]

# on/off: (name, source) at the end with entity.names.enabled on and off; source None, "dhcp" or
# "linked_dhcp".  ever: (name, source) seen at some point with it on.
def want(m, conf, kind, on, off, ever=None, user=None, wired=None):
    expect[macs(m).upper()] = {"confidence": conf, "kind": kind, "on": list(on), "off": list(off),
        "ever": list(ever) if ever else None, "user": user, "wired": wired}

def client(air, m, n=3, ip=None):
    aid[0] += 1
    air.add(assoc_req(m, nseq()))
    air.add(assoc_resp(m, aid[0]))
    for _ in range(n):
        air.add(to_ds(m, ip))

NONE = (None, None)

def main_captures(d):
    air = pcap(os.path.join(d, "wifi.pcap"), 105)
    wire = pcap(os.path.join(d, "wire.pcap"), 1)
    air_late = pcap(os.path.join(d, "wifi-late.pcap"), 105)
    wire_late = pcap(os.path.join(d, "wire-late.pcap"), 1)

    air.add(beacon(AP, SSID, nseq()))
    g = lambda n: mac("00:00:5e:00:53:%02x" % n)
    loc = lambda n: mac("02:00:00:00:c2:%02x" % n)
    br = lambda n: mac("02:00:00:00:b2:%02x" % n)

    # A client and its Ethernet record: air_ip on the air, wire_ip on the wire (the same for the
    # IPv4 bonus), and the Ethernet record's DHCP name
    def pair(m, air_ip, wire_ip, name, t=WIRED_T):
        client(air, m, ip=air_ip)
        wire.add(wire_arp(m, wire_ip))
        wire_name(wire, m, name, t)

    # Associated client with a global MAC: 80, inherits
    pair(g(0x60), "198.51.100.60", "192.0.2.60", b"wired-a80")
    want(g(0x60), 80, "client", ("wired-a80", "linked_dhcp"), NONE, wired="wired-a80")
    # Locally administered MAC: 75 doesn't; with the IPv4 match, 85 does
    pair(loc(1), "198.51.100.61", "192.0.2.61", b"wired-r75")
    want(loc(1), 75, "client", NONE, NONE, wired="wired-r75")
    pair(loc(2), "192.0.2.62", "192.0.2.62", b"wired-r85")
    want(loc(2), 85, "client", ("wired-r85", "linked_dhcp"), NONE, wired="wired-r85")
    # A name every output must escape
    esc = "Lab \"PC\" <1> & 'x' ]]>"
    pair(g(0x63), "192.0.2.63", "192.0.2.63", esc.encode())
    want(g(0x63), 90, "client", (esc, "linked_dhcp"), NONE, wired=esc)

    # Bridged hosts (from-DS sources behind the AP): 70, 80 with the IPv4 match
    def bridged(m, air_ip, wire_ip, name):
        for _ in range(2):
            air.add(from_ds(m, g(0x60), air_ip, "198.51.100.60"))
        wire.add(wire_arp(m, wire_ip))
        wire_name(wire, m, name)

    bridged(br(1), "192.0.2.64", "192.0.2.64", b"wired-b80")
    want(br(1), 80, "bridged", ("wired-b80", "linked_dhcp"), NONE, wired="wired-b80")
    bridged(br(2), "198.51.100.65", "192.0.2.65", b"wired-b70")
    want(br(2), 70, "bridged", NONE, NONE, wired="wired-b70")

    # The client's own DISCOVER against the Ethernet name: the newer wins, the own one on a tie or
    # when it's the same name
    def own(m, own_name, own_t, wired_name, wired_t):
        client(air, m, ip="198.51.100.%d" % (m[5]))
        air.add(discover(m, own_name, nseq()), t=own_t)
        wire.add(wire_arp(m, "192.0.2.%d" % (m[5])))
        wire_name(wire, m, wired_name, wired_t)

    own(g(0x66), b"own-new", T0 + 200, b"wired-old", T0 + 100)
    want(g(0x66), 80, "client", ("own-new", "dhcp"), ("own-new", "dhcp"), wired="wired-old")
    own(g(0x67), b"own-old", T0 + 100, b"wired-new", T0 + 200)
    want(g(0x67), 80, "client", ("wired-new", "linked_dhcp"), ("own-old", "dhcp"), wired="wired-new")
    own(g(0x68), b"own-tie", T0 + 150, b"wired-tie", T0 + 150)
    want(g(0x68), 80, "client", ("own-tie", "dhcp"), ("own-tie", "dhcp"), wired="wired-tie")
    own(g(0x69), b"samename", T0 + 100, b"SameName", T0 + 200)
    want(g(0x69), 80, "client", ("samename", "dhcp"), ("samename", "dhcp"), wired="SameName")

    # Inherited, then the link drops with both records present: the Ethernet record fills its
    # IPv4 list, so the bridged host loses the IPv4 bonus and falls to 70
    bridged(br(3), "192.0.2.66", "192.0.2.66", b"wired-drop")
    want(br(3), 70, "bridged", NONE, NONE, ever=("wired-drop", "linked_dhcp"), wired="wired-drop")

    # Inherited, then the client becomes an AP (hidden SSID, so no name of its own): 80 with the
    # IPv4 bonus, at the threshold, but an AP never takes a name from the wire
    pair(g(0x6b), "192.0.2.107", "192.0.2.107", b"wired-toap")
    want(g(0x6b), 80, "ap", NONE, NONE, ever=("wired-toap", "linked_dhcp"), wired="wired-toap")

    # Inherited, then the client beacons an SSID: a real name wins
    pair(g(0x6c), "198.51.100.108", "192.0.2.108", b"wired-real")
    want(g(0x6c), 70, "ap", ("real-ssid", None), ("real-ssid", None), ever=("wired-real", "linked_dhcp"),
            wired="wired-real")

    # The Ethernet name changes later: the Wi-Fi record follows
    pair(g(0x6d), "198.51.100.109", "192.0.2.109", b"wchg-one")
    want(g(0x6d), 80, "client", ("wchg-two", "linked_dhcp"), NONE, ever=("wchg-one", "linked_dhcp"),
            wired="wchg-two")

    # A user name is never touched, and keeps the common name
    pair(g(0x6e), "198.51.100.110", "192.0.2.110", b"wired-user")
    want(g(0x6e), 80, "client", ("wired-user", "linked_dhcp"), NONE, user="Test User", wired="wired-user")

    # An AP with a hidden SSID and a DHCP name on the wire: linked at 70, never named
    hap = mac("02:00:00:00:a2:01")
    air.add(beacon(hap, b"", nseq()))
    wire.add(wire_arp(hap, "192.0.2.120"))
    wire_name(wire, hap, b"wired-ap")
    want(hap, 70, "ap", NONE, NONE, wired="wired-ap")

    air.add(beacon(AP, SSID, nseq()))
    air.close()
    wire.close()

    # Late frames, behind fillers
    for _ in range(LATE_FILLER):
        air_late.add(beacon(AP, SSID, nseq()))
        wire_late.add(wire_arp(FILLER, "198.51.100.250"))

    for k in range(7):
        wire_late.add(wire_arp(br(3), "192.0.2.%d" % (200 + k)))
    air_late.add(beacon(g(0x6b), b"", nseq()))
    air_late.add(beacon(g(0x6c), b"real-ssid", nseq()))
    wire_name(wire_late, g(0x6d), b"wchg-two", T0 + 300)

    air_late.close()
    wire_late.close()

def expire_captures(d):
    air = pcap(os.path.join(d, "expire-wifi.pcap"), 105)
    wire = pcap(os.path.join(d, "expire-wire.pcap"), 1)
    m = mac("00:00:5e:00:53:70")

    air.add(beacon(AP, SSID, nseq()))
    # More frames than tracker.devices.timeout_packets (link_run.sh: 10), so only the Ethernet record expires
    client(air, m, n=12, ip="198.51.100.112")
    wire.add(wire_arp(m, "192.0.2.112"))
    wire_name(wire, m, b"wired-exp")
    air.close()
    wire.close()
    return {"wifi": macs(m).upper(), "name": "wired-exp"}

def main():
    if len(sys.argv) != 2 or not os.path.isdir(sys.argv[1]):
        sys.exit("usage: link_pcaps.py <outdir>")
    d = sys.argv[1]
    main_captures(d)
    exp = expire_captures(d)
    with open(os.path.join(d, "manifest.json"), "w") as f:
        json.dump({"expect": expect, "expire": exp, "late_filler": LATE_FILLER}, f, indent=1)

if __name__ == "__main__":
    main()
