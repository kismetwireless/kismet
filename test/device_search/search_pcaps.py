# Synthetic Wi-Fi (DLT 105, raw 802.11) and Ethernet (DLT 1) pcaps for searching device lists by
# DHCP hostname and IP address.  Every address is synthetic: MACs 02:xx (locally administered),
# IPv4 192.0.2/24, 198.51.100/24 and 203.0.113/24, IPv6
# 2001:db8::/32, names under example.com or generic.
#
# Usage: search_pcaps.py <wifi.pcap> <wire.pcap> <manifest.json>
#
# Wi-Fi, two open APs:
#   w1  client of both APs: DHCP discover with hostname wifi-laptop-one, a from-DS DHCP ACK for
#       198.51.100.21 (netmask, router) from AP1, to-DS UDP from 198.51.100.99 through AP2
#   w2  DHCP discover with hostname wifi-phone-two, to-DS UDP from 192.0.2.77
#   w3  DHCP discover with a hostile hostname
#   w4  to-DS UDP to the broadcast address only from 0.0.0.0: a client with no address
# Ethernet:
#   e1  DHCP request with hostname wired-printer-one, ACKed for 192.0.2.50, then an ARP for it
#   e2  gratuitous ARP for 203.0.113.60, DHCPv6 request with FQDN wired-nas-two.example.com,
#       and a reply leasing 2001:db8::5:1
#   e3  DHCP request with a hostile hostname
#   e4  gratuitous ARP for 192.0.2.200
# The manifest names each device's MAC and what it should be found by.
import json, os, struct, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "ethernet"))
sys.path.insert(0, os.path.join(HERE, "..", "entity"))
from eth_pcaps import (mac, macs, ip4, ip6, eth, udp, udp4, l4sum6, ipv6, arp, dhcp4, dhcp6,  # noqa: E402
                       client_id, duid_llt, dns_name, PRL, BC)
from wifi_link_pcaps import pcap, ie, hdr, RATES, SNAP_IP  # noqa: E402

AP1 = mac("02:00:00:00:a5:01")
AP2 = mac("02:00:00:00:a5:02")
W1, W2, W3, W4 = (mac("02:00:00:00:c5:%02x" % i) for i in (1, 2, 3, 4))
E1, E2, E3, E4 = (mac("02:00:00:00:e5:%02x" % i) for i in (1, 2, 3, 4))
SERVER = mac("02:00:00:00:53:51")
WIFI_HOSTILE = b'wifi-evil"\\q\x01\x07\x1b[31m\xff\xfe\xc0\x80<x>&]]>'
WIRE_HOSTILE = b"wired-evil'\"\x02\x1f\xf5\x80<y>&amp;"


def beacon(ap, ssid, seq):
    body = struct.pack("<QHH", seq * 102400, 100, 0x0001) + ie(0, ssid) + RATES + ie(3, b"\x06")
    return hdr(0x80, 0, BC, ap, ap, seq) + body


def to_ds(ap, src, dst, payload, seq):
    return hdr(0x08, 0x01, ap, src, dst, seq) + SNAP_IP + payload


def from_ds(ap, dst, src, payload, seq):
    return hdr(0x08, 0x02, dst, ap, src, seq) + SNAP_IP + payload


def discover(m, xid, name):
    opts = [(61, client_id(m)), (12, name), (55, PRL)]
    return udp4("0.0.0.0", "255.255.255.255", 68, 67, dhcp4(1, 1, xid, m, opts))


def ack(m, xid, yiaddr, server, mask, router):
    opts = [(54, ip4(server)), (51, struct.pack("!I", 3600)), (1, ip4(mask)), (3, ip4(router))]
    return udp4(server, yiaddr, 67, 68, dhcp4(2, 5, xid, m, opts, yiaddr=yiaddr, siaddr=server))


def main():
    if len(sys.argv) != 4:
        sys.exit("usage: search_pcaps.py wifi.pcap wire.pcap manifest.json")

    air = pcap(sys.argv[1], 105, 1_790_000_000)
    wire = pcap(sys.argv[2], 1, 1_790_000_000)
    seq = 0

    def nseq():
        nonlocal seq
        seq += 1
        return seq

    for k in range(3):
        air.add(beacon(AP1, b"search-test-one", nseq()))
        air.add(beacon(AP2, b"search-test-two", nseq()))

    air.add(to_ds(AP1, W1, BC, discover(W1, 0x7001, b"wifi-laptop-one"), nseq()))
    air.add(from_ds(AP1, W1, AP1, ack(W1, 0x7001, "198.51.100.21", "198.51.100.1", "255.255.255.0",
        "198.51.100.1"), nseq()))
    air.add(to_ds(AP2, W1, BC, udp4("198.51.100.99", "198.51.100.255", 40000, 9, b"search"), nseq()))

    air.add(to_ds(AP1, W2, BC, discover(W2, 0x7002, b"wifi-phone-two"), nseq()))
    air.add(to_ds(AP1, W2, BC, udp4("192.0.2.77", "192.0.2.255", 40000, 9, b"search"), nseq()))

    air.add(to_ds(AP1, W3, BC, discover(W3, 0x7003, WIFI_HOSTILE), nseq()))

    air.add(to_ds(AP2, W4, BC, udp4("0.0.0.0", "255.255.255.255", 40000, 9, b"none"), nseq()))

    for k in range(3):
        air.add(beacon(AP1, b"search-test-one", nseq()))

    # Ethernet: DHCP request and ACK
    wire.add(eth(BC, E1, 0x0800, udp4("0.0.0.0", "255.255.255.255", 68, 67, dhcp4(1, 3, 0x8001, E1,
        [(61, client_id(E1)), (12, b"wired-printer-one"), (50, ip4("192.0.2.50")), (55, PRL)]))))
    wire.add(eth(E1, SERVER, 0x0800, ack(E1, 0x8001, "192.0.2.50", "192.0.2.254", "255.255.255.0",
        "192.0.2.1")))

    # ARP, then DHCPv6 request and reply
    wire.add(eth(BC, E2, 0x0806, arp(2, E2, "203.0.113.60", BC, "203.0.113.60")))
    v6c, v6s = "fe80::ff:fe00:e502", "fe80::ff:fe00:5351"
    xid6 = 0x5e5e01
    sid = (2, duid_llt(SERVER))
    ia = (3, struct.pack("!III", 1, 1800, 2880) + struct.pack("!HH16sII", 5, 24, ip6("2001:db8::5:1"), 3600, 7200))
    o6 = [(1, duid_llt(E2)), (8, b"\x00\x00"), (39, b"\x01" + dns_name("wired-nas-two.example.com")), sid, ia]
    s6 = lambda p, s: l4sum6(v6c, "ff02::1:2", p, s)
    wire.add(eth(mac("33:33:00:01:00:02"), E2, 0x86dd, ipv6(v6c, "ff02::1:2", 17, udp(546, 547, dhcp6(3, xid6, o6), s6))))
    s6s = lambda p, s: l4sum6(v6s, v6c, p, s)
    wire.add(eth(E2, SERVER, 0x86dd, ipv6(v6s, v6c, 17, udp(547, 546, dhcp6(7, xid6, [sid, (1, duid_llt(E2)), ia]), s6s))))

    wire.add(eth(BC, E3, 0x0800, udp4("0.0.0.0", "255.255.255.255", 68, 67, dhcp4(1, 3, 0x8003, E3,
        [(61, client_id(E3)), (12, WIRE_HOSTILE), (55, PRL)]))))

    wire.add(eth(BC, E4, 0x0806, arp(2, E4, "192.0.2.200", BC, "192.0.2.200")))

    # Kismet doesn't always keep the address from a replayed ACK (seen on master too), so e1
    # also announces it, with a few frames after
    wire.add(eth(BC, E1, 0x0806, arp(2, E1, "192.0.2.50", BC, "192.0.2.50")))
    for k in range(3):
        wire.add(eth(BC, E4, 0x0806, arp(2, E4, "192.0.2.200", BC, "192.0.2.200")))

    air.close()
    wire.close()

    man = {
        "ap1": macs(AP1), "ap2": macs(AP2), "server": macs(SERVER),
        "w1": macs(W1), "w2": macs(W2), "w3": macs(W3), "w4": macs(W4),
        "e1": macs(E1), "e2": macs(E2), "e3": macs(E3), "e4": macs(E4),
        # What the replayed DHCP ACK and UDP frames carry, to check the stored values against
        "w1_ap1_ip": "198.51.100.21", "w1_ap1_mask": "255.255.255.0", "w1_ap1_gw": "198.51.100.1",
        "w1_ap2_ip": "198.51.100.99", "w2_ip": "192.0.2.77",
    }
    with open(sys.argv[3], "w") as f:
        json.dump(man, f, indent=1)


if __name__ == "__main__":
    main()
