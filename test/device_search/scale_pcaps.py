# Scale captures for timing device list searches over hostnames and IP addresses.  Synthetic
# addresses only (MACs 02:xx, IPv4 10/8 and 198.18/15 benchmark space, generic names).
#
# Usage: scale_pcaps.py <scale|worst> <wifi.pcap> <wire.pcap> [--clients N] [--records N] [--wired N]
#   scale  N Wi-Fi clients (default 10000) with 1-8 client records each (DHCP hostname and UDP
#          from an address), N Ethernet hosts (default 2000) with 8 names and 8 IPv4 addresses
#   worst  N clients (default 500) with --records client records each (default 4096): UDP
#          from an address through each AP, and a hostname on every 64th
import os, struct, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "ethernet"))
sys.path.insert(0, os.path.join(HERE, "..", "entity"))
from eth_pcaps import eth, udp4, arp, dhcp4, client_id, BC  # noqa: E402
from wifi_link_pcaps import pcap, hdr, SNAP_IP  # noqa: E402


def m6(kind, n):
    return bytes([0x02, kind]) + struct.pack("!I", n)


WIFI_NET, WIFI_SIZE = (198 << 24) | (18 << 16), 1 << 17
WIRE_NET, WIRE_SIZE = 10 << 24, 1 << 24


def ip(n, net, size):
    v = net + 1 + n % (size - 2)
    return "%d.%d.%d.%d" % (v >> 24, (v >> 16) & 255, (v >> 8) & 255, v & 255)


def wifi(air, n_clients, records, name_every):
    seq = 0
    for c in range(n_clients):
        cm = m6(0xc5, c)
        nrec = records if records else 1 + c % 8
        for r in range(nrec):
            ap = m6(0xa5, r)
            seq = (seq + 1) & 0xfff
            if r % name_every == 0:
                d = dhcp4(1, 1, (c << 12) | r, cm, [(61, client_id(cm)), (12, b"scale-host-%d-%d" % (c, r))])
                air.add(hdr(0x08, 0x01, ap, cm, BC, seq) + SNAP_IP + udp4("0.0.0.0", "255.255.255.255", 68, 67, d))
            src = ip(c * 8 + r if not records else c, WIFI_NET, WIFI_SIZE)
            air.add(hdr(0x08, 0x01, ap, cm, BC, seq) + SNAP_IP + udp4(src, "198.19.255.255", 40000, 9, b"s"))


def wired(wire, n):
    for h in range(n):
        hm = m6(0xe5, h)
        for k in range(8):
            a = ip(h * 8 + k, WIRE_NET, WIRE_SIZE)
            wire.add(eth(BC, hm, 0x0806, arp(2, hm, a, BC, a)))
            d = dhcp4(1, 3, (h << 4) | k, hm, [(61, client_id(hm)), (12, b"wired-scale-%d-%d" % (h, k))])
            wire.add(eth(BC, hm, 0x0800, udp4("0.0.0.0", "255.255.255.255", 68, 67, d)))


def main():
    a = sys.argv[1:]
    if len(a) < 3 or a[0] not in ("scale", "worst"):
        sys.exit("usage: scale_pcaps.py <scale|worst> wifi.pcap wire.pcap [--clients N] [--records N] [--wired N]")
    kw = {"--clients": None, "--records": None, "--wired": None}
    i = 3
    while i < len(a):
        if a[i] not in kw or i + 1 >= len(a):
            sys.exit("unknown or incomplete option %s" % a[i])
        kw[a[i]] = int(a[i + 1])
        i += 2

    air = pcap(a[1], 105, 1_790_000_000)
    wire = pcap(a[2], 1, 1_790_000_000)
    if a[0] == "scale":
        wifi(air, kw["--clients"] or 10000, 0, 1)
        wired(wire, 2000 if kw["--wired"] is None else kw["--wired"])
    else:
        wifi(air, kw["--clients"] or 500, kw["--records"] or 4096, 64)
        wired(wire, kw["--wired"] or 0)
    air.close()
    wire.close()


if __name__ == "__main__":
    main()
