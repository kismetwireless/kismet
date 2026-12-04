# Test pcaps for the shared sequence counter detection (DOT11KARMA reason 4): one radio
# beaconing a pool of BSSIDs from one counter, and the benign cases that must stay quiet.
# Usage: seqstream_pcaps.py <scenario> <outdir>
# Locally administered MACs and generic SSIDs only.
import random, struct, sys

BC = b"\xff" * 6
RATES = b"\x01\x08\x82\x84\x8b\x96\x0c\x12\x18\x24"
T0 = 1_790_000_000     # capture epoch
MS = 1000
TU = 1024

def bss(n): return bytes([0x02, 0, 0, (n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff])

def beacon(bssid, seq, ssid, chan=6):
    hdr = struct.pack("<BBH", 0x80, 0, 0) + BC + bssid + bssid + struct.pack("<H", (seq & 0xfff) << 4)
    fixed = struct.pack("<QHH", 0, 100, 0x0401)
    return hdr + fixed + b"\x00" + bytes([len(ssid)]) + ssid + RATES + b"\x03\x01" + bytes([chan])

def radiotap(freq):
    # flags present: channel (bit 3); 2 byte alignment after the 8 byte header
    return struct.pack("<BBHI", 0, 0, 12, 1 << 3) + struct.pack("<HH", freq, 0x00a0)

def write(path, frames, dlt=105):
    # frames: (us offset, bytes, freq or None)
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, dlt))
        for t, body, freq in sorted(frames, key=lambda x: x[0]):
            data = (radiotap(freq) if dlt == 127 else b"") + body
            sec, usec = T0 + t // 1_000_000, t % 1_000_000
            f.write(struct.pack("<IIII", sec, usec, len(data), len(data)) + data)

def pool(first, n, rounds, seq0, step, ssids=None, start=0, extra=0, freq=None):
    out, seq, t = [], seq0, start
    for r in range(rounds):
        for i in range(n):
            ssid = ssids[i] if ssids else b"pool-%02d" % i
            out.append((t, beacon(bss(first + i), seq, ssid), freq))
            seq += 1 + (extra if extra and i % 3 == 0 else 0)
            t += step
    return out

def independent(aps, rounds, busy, seed):
    rng = random.Random(seed)
    out = []
    for a in range(aps):
        seq, t = rng.randrange(4096), rng.randrange(102_400)
        interval = 100 * TU + rng.randrange(200) - 100
        for k in range(rounds):
            out.append((t, beacon(bss(0x1000 + a), seq, b"net-%03d" % a), None))
            seq += 1 + (rng.randrange(6) if rng.randrange(busy) == 0 else 0)
            t += interval
    return out

HOSTILE = [b"%s%n%x", b"<a>&\"'", b"]]>", b"\x1b[31m", b"\xc0\x80", b"\xf4\x90\x80\x80",
           b"=cmd|x", b"\x00x", b"\xff\xfe", b"a\nb", b"\\u0000", b"\xe2\x80\xae"]

def build(name, outdir):
    if name in ("pool12", "ignored", "off"):
        write(outdir + "/a.pcap", pool(0x100, 12, 40, 100, 8 * MS))
    elif name == "pool9":
        write(outdir + "/a.pcap", pool(0x100, 9, 40, 100, 11 * MS))
    elif name == "vap8":
        # one AP, 8 networks on one radio and one counter, probe responses in between
        write(outdir + "/a.pcap", pool(0x200, 8, 300, 4000, 100 * TU // 8, extra=2))
    elif name == "staircase":
        out = []
        for k in range(300):
            for i in range(40):
                out.append((k * 100 * TU + i * MS, beacon(bss(0x300 + i), 1000 + i + k, b"stair-%02d" % i), None))
        write(outdir + "/a.pcap", out)
    elif name == "dense":
        write(outdir + "/a.pcap", independent(120, 300, 1, 9))
    elif name == "hostile":
        write(outdir + "/a.pcap", pool(0x100, 12, 40, 4090, 8 * MS, ssids=HOSTILE))
    elif name == "twosource":
        frames = pool(0x100, 12, 40, 100, 8 * MS)
        write(outdir + "/a.pcap", frames)
        write(outdir + "/b.pcap", [(t + 2 * MS, b, f) for t, b, f in frames])
    elif name == "split":
        # the pool's BSSIDs alternate between two channels: no channel has 10
        frames = pool(0x100, 12, 40, 100, 8 * MS)
        write(outdir + "/a.pcap", [(t, b, 2437 if b[15] & 1 else 2462) for t, b, f in frames], dlt=127)
    elif name == "radiotap":
        write(outdir + "/a.pcap", pool(0x100, 12, 40, 100, 8 * MS, freq=2437), dlt=127)
    elif name == "relearn":
        # the pool's radio restarts its counter far away, one BSSID silent since: the pool is
        # found again on the new counter and keeps its id
        write(outdir + "/a.pcap", pool(0x100, 12, 8, 100, 8 * MS) +
              pool(0x100, 11, 40, 2100, 8 * MS, start=12 * 8 * 8 * MS))
    elif name == "twopool":
        # two radios, a pool each on its own channel and counter, heard at once
        write(outdir + "/a.pcap", pool(0x100, 12, 40, 100, 8 * MS, freq=2437) +
              pool(0x400, 12, 40, 2000, 8 * MS, start=4 * MS, freq=2462), dlt=127)
    else:
        raise SystemExit("unknown scenario " + name)

if __name__ == "__main__":
    build(sys.argv[1], sys.argv[2])
