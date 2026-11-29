#!/usr/bin/env python3
"""Writes radiotap pcaps for the client rate history (dot11_rate_history.cc) server test, and
the per-client history they should give.

<out>/history.pcap: one AP and its clients.  Client A sends HT data to the AP (to a host
beyond it, to a group address, to client B) and legacy data, and is sent VHT data by the AP
(also relayed from B), and one uplink frame out of order that still counts; A's null data,
retries, probe request, a bad PLCP frame, an unequal modulation (unrated) frame, a frame
more than a day late, frames with capture times at or before 2000-01-01
and one far in the future are not counted in the buckets.  A multicast downlink frame, a WDS
4-address frame, a legacy-only client C, an unrated-only client D and a client E whose HT
frames all have invalid or future capture times give no history (E takes no cap slot).
<out>/history_expected.json: the expected endpoint values per client address.

<out>/clients.pcap (with --clients N): N clients each sending HT data to the AP, for the
client cap and memory tests.

<out>/rotate.pcap (with --rotate N): N clients that each send HT data for 30 s, one starting
every 25 s, for a realtime replay with a small dot11_rate_history_max_clients: the cap frees
the histories of the clients that went quiet so newer ones get one.

    python3 -I test/dot11_rate/history_pcaps.py <out dir> [--clients N] [--rotate N]
"""

import json
import os
import struct
import sys

DLT_RADIOTAP = 127

# 2026-01-01 00:00:00 UTC, a minute and hour boundary
T0 = 1767225600
# 2030-01-01, past any wall time the test runs at plus 5 minutes
FUTURE = 1893456000

AP = "02:00:00:00:00:01"
A = "02:00:00:00:00:0a"
B = "02:00:00:00:00:0b"
C = "02:00:00:00:00:0c"
D = "02:00:00:00:00:0d"
E = "02:00:00:00:00:0e"
WIRED = "02:00:00:00:00:99"
WDS_TA = "02:00:00:00:00:aa"
WDS_RA = "02:00:00:00:00:ab"
BCAST = "ff:ff:ff:ff:ff:ff"
MCAST = "03:00:00:00:00:fb"

# --rotate: client n starts n * ROTATE_STEP_S seconds after the first and sends for
# ROTATE_ACTIVE_S seconds
ROTATE_STEP_S = 25
ROTATE_ACTIVE_S = 30

LAYOUT = {1: (1, 1), 2: (1, 1), 3: (2, 4), 5: (1, 1), 14: (2, 2), 19: (1, 3), 21: (2, 12)}


def mac(s):
    return bytes.fromhex(s.replace(":", ""))


def radiotap(fields):
    present = 0
    for bit, _ in fields:
        present |= 1 << bit
    body = bytearray()
    for bit, data in sorted(fields):
        align, size = LAYOUT[bit]
        assert len(data) == size
        while (8 + len(body)) % align:
            body.append(0)
        body += data
    return struct.pack("<BBHI", 0, 0, 8 + len(body), present) + bytes(body)


def common():
    return [(1, b"\0"), (3, struct.pack("<HH", 5180, 0x0140)), (5, struct.pack("<b", -40))]


def ht(idx, bw40=False, sgi=False, rx=None):
    f = common() + [(19, bytes([0x07, (1 if bw40 else 0) | (0x04 if sgi else 0), idx]))]
    if rx is not None:
        f.append((14, struct.pack("<H", rx)))
    return radiotap(f)


def vht(mcs, nss, bw_code=4, sgi=True):
    known = 0x0004 | 0x0040 | 0x0080
    users = bytes([(mcs << 4) | nss, 0, 0, 0])
    return radiotap(common() + [(21, struct.pack("<HBB", known, 0x04 if sgi else 0, bw_code) + users + b"\0\0\0\0")])


def legacy(rate_500k):
    return radiotap(common() + [(2, bytes([rate_500k]))])


class seq:
    n = 0


def dot11(fc0, flags, a1, a2, a3, a4=None, qos=True, body=True):
    seq.n += 1
    hdr = bytes([fc0, flags]) + b"\0\0" + mac(a1) + mac(a2) + mac(a3) + struct.pack("<H", (seq.n & 0xfff) << 4)
    if a4 is not None:
        hdr += mac(a4)
    if qos:
        hdr += b"\0\0"
    if body:
        # LLC/SNAP, local experimental ethertype, a counter so no two frames are identical
        hdr += bytes([0xaa, 0xaa, 0x03, 0, 0, 0, 0x88, 0xb5]) + struct.pack("<I", seq.n) + bytes(16)
    return hdr


def qos_up(src, da, retry=False):
    return dot11(0x88, 0x01 | (0x08 if retry else 0), AP, src, da)


def qos_down(dst, sa):
    return dot11(0x88, 0x02, dst, AP, sa)


def null_up(src):
    return dot11(0x48, 0x01, AP, src, AP, qos=False, body=False)


def probe_req(src):
    seq.n += 1
    return (bytes([0x40, 0x00]) + b"\0\0" + mac(BCAST) + mac(src) + mac(BCAST) +
            struct.pack("<H", (seq.n & 0xfff) << 4) + bytes([0, 0, 1, 4, 0x82, 0x84, 0x8b, 0x96]))


def wds(src, dst):
    return dot11(0x88, 0x03, WDS_RA, WDS_TA, dst, src)


def write_pcap(path, packets):
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, DLT_RADIOTAP))
        for ts, p in packets:
            f.write(struct.pack("<IIII", ts, 0, len(p), len(p)))
            f.write(p)


def main():
    out = sys.argv[1]
    n_clients = 0
    n_rotate = 0
    args = sys.argv[2:]
    while len(args) >= 2:
        if args[0] == "--clients":
            n_clients = int(args[1])
        elif args[0] == "--rotate":
            n_rotate = int(args[1])
        else:
            sys.exit("history_pcaps: unknown option %s" % args[0])
        args = args[2:]
    os.makedirs(out, exist_ok=True)

    p = []

    def add(ts, rt, frame):
        p.append((ts, rt + frame))

    # Minute 0, uplink from A: HT MCS 7 (65 Mbps) to a host beyond the AP, a group DA and B
    for i in range(10):
        add(T0 + i, ht(7), qos_up(A, WIRED))
    for i in range(2):
        add(T0 + 10 + i, ht(7), qos_up(A, BCAST))
    for i in range(2):
        add(T0 + 12 + i, ht(7), qos_up(A, B))
    # Legacy 54 Mbps after HT
    for i in range(2):
        add(T0 + 14 + i, legacy(108), qos_up(A, WIRED))

    # Not counted: null data, retries, management
    for i in range(3):
        add(T0 + 16 + i, ht(7), null_up(A))
    for i in range(3):
        add(T0 + 19 + i, ht(0), qos_up(A, WIRED, retry=True))
    add(T0 + 22, legacy(2), probe_req(A))

    # Downlink to A: VHT MCS 9, 2 streams, 80 MHz, short GI; from a host beyond the AP and from B
    for i in range(5):
        add(T0 + 23 + i, vht(9, 2), qos_down(A, WIRED))
    for i in range(2):
        add(T0 + 28 + i, vht(9, 2), qos_down(A, B))

    # Group addressed downlink and WDS: nobody's history
    for i in range(3):
        add(T0 + 30 + i, ht(1), qos_down(MCAST, WIRED))
    for i in range(3):
        add(T0 + 33 + i, ht(1), wds(WIRED, A))

    # Unrated uplink: bad PLCP and unequal modulation MCS 33
    for i in range(2):
        add(T0 + 36 + i, ht(7, rx=0x0002), qos_up(A, WIRED))
    add(T0 + 38, ht(33), qos_up(A, WIRED))

    # C only legacy, D only unrated: no history
    for i in range(3):
        add(T0 + 39 + i, legacy(108), qos_up(C, WIRED))
    for i in range(3):
        add(T0 + 42 + i, ht(40), qos_up(D, WIRED))

    # Minute 2: HT MCS 3 (26 Mbps); then a frame out of order for the closed minute 0, which
    # counts there, and a late one from three days before, which doesn't count
    add(T0 + 125, ht(3), qos_up(A, WIRED))
    add(T0 + 5, ht(7), qos_up(A, WIRED))
    add(T0 - 3 * 86400, ht(7), qos_up(A, WIRED))

    # Invalid and future capture times
    add(0, ht(7), qos_up(A, WIRED))
    add(946684800, ht(7), qos_up(A, WIRED))
    add(FUTURE, ht(7), qos_up(A, WIRED))

    # E: HT data, but only at invalid or future capture times
    add(0, ht(7), qos_up(E, WIRED))
    add(946684800, ht(7), qos_up(E, WIRED))
    add(FUTURE, ht(7), qos_up(E, WIRED))

    write_pcap(os.path.join(out, "history.pcap"), p)

    m0 = T0 // 60
    m2 = m0 + 2
    h0 = T0 // 3600
    up_rates = [65000] * 15 + [54000] * 2
    expected = {
        A: {
            "uplink": {
                "frames": 18, "late": 1, "future": 1, "invalid": 2, "unrated": 3, "last_time": T0 + 125,
                "minute_start": (m2 - 59) * 60, "hour_start": (h0 - 23) * 3600,
                "minutes": {57: {"frames": 17, "max_kbps": 65000, "mean_kbps": sum(up_rates) // 17,
                                 "mode": 2, "mcs": 7, "nss": 1, "bw_mhz": 20, "gi_ns": 800},
                            59: {"frames": 1, "max_kbps": 26000, "mean_kbps": 26000,
                                 "mode": 2, "mcs": 3, "nss": 1, "bw_mhz": 20, "gi_ns": 800}},
                "hours": {23: {"frames": 18, "max_kbps": 65000, "mean_kbps": (sum(up_rates) + 26000) // 18,
                               "mode": 2, "mcs": 7, "nss": 1, "bw_mhz": 20}},
            },
            "downlink": {
                "frames": 7, "late": 0, "future": 0, "invalid": 0, "unrated": 0, "last_time": T0 + 29,
                "minute_start": (m0 - 59) * 60,
                "minutes": {59: {"frames": 7, "mode": 3, "mcs": 9, "nss": 2, "bw_mhz": 80, "gi_ns": 400}},
                "hours": {23: {"frames": 7, "mode": 3, "mcs": 9, "nss": 2, "bw_mhz": 80}},
            },
            "summary": {"uplink_kbps": 26000, "uplink_mode": 2, "uplink_mcs": 3, "uplink_nss": 1,
                        "uplink_bw_mhz": 20, "downlink_mode": 3, "downlink_mcs": 9, "downlink_nss": 2,
                        "downlink_bw_mhz": 80},
        },
        B: None,
        C: None,
        D: None,
        E: None,
        WIRED: None,
        AP: None,
    }

    with open(os.path.join(out, "history_expected.json"), "w") as f:
        json.dump(expected, f, indent=1)

    if n_clients:
        cp = []
        for c in range(n_clients):
            cm = "06:00:%02x:%02x:%02x:%02x" %((c >> 24) & 0xff, (c >> 16) & 0xff, (c >> 8) & 0xff, c & 0xff)
            for i in range(2):
                cp.append((T0 + 3600 + i, ht(5) + qos_up(cm, WIRED)))
                cp.append((T0 + 3600 + i, vht(4, 1) + qos_down(cm, WIRED)))
        write_pcap(os.path.join(out, "clients.pcap"), cp)

    if n_rotate:
        rp = []
        for c in range(n_rotate):
            cm = "06:01:00:00:00:%02x" % (c & 0xff)
            start = T0 + 7200 + c * ROTATE_STEP_S
            for t in range(start, start + ROTATE_ACTIVE_S, 2):
                rp.append((t, ht(5) + qos_up(cm, WIRED)))
                rp.append((t, vht(4, 1) + qos_down(cm, WIRED)))
        rp.sort(key=lambda e: e[0])
        write_pcap(os.path.join(out, "rotate.pcap"), rp)

    print("history_pcaps: %d frames%s" % (len(p), ", %d clients" % n_clients if n_clients else ""))


if __name__ == "__main__":
    main()
