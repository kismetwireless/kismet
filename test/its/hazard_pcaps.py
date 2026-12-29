# Test pcaps for ITS hazard warnings (hazard_run.sh): DENMs in GeoNetworking packets of 802.11
# OCB frames (its_pcaps.py framing, gen_uper.py bodies) with detection and reference times that
# match the packet times, so they're fresh when heard.  Each scenario is one pcap read at full
# speed:
#   hz_life    new, repetitions, an update with a new cause (changed), updates with only a new
#              reference time or a 20 m move (no event), a second warning, a cancellation
#   hz_expire  validity running out by packet time (CAMs move the clock), then one that runs out
#              with the server idle
#   hz_negate  another station negates a warning; a cancellation of an unknown action id
#   hz_relayed a DENM relayed for another station (counted only) and one repeated by a station
#              for another's action id (tracked, linked to the repeating station)
#   hz_replay  an old DENM replayed, one stamped in the future, an update older than the newest
#   hz_over    an update that was over when it was sent ends the warning; a longer, older one
#              heard after it doesn't raise it again
#   hz_ahead   a live-time capture, not in time order, with S2 heard by a source up to 200 s
#              ahead: a CAM, an update that looks over by that clock, a short warning and a
#              repetition; S1's warning stays active and its own next repetition links it again
#   hz_flood   one station minting 100 action ids, then 200 stations with one each
#   hz_cap     the same, with the default table size
#   hz_revoke  a station with an active warning later beacons as an access point
#   hz_off     a DENM with hazard tracking turned off
# Usage: hazard_pcaps.py <scenario> <outdir>
# Locally administered MACs, open-ocean positions and made-up values only.
import os, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gen_uper as u
import its_pcaps as p

def mac(s): return bytes.fromhex(s.replace(":", ""))
S1 = mac("02:00:00:00:4c:01")
S2 = mac("02:00:00:00:4c:02")
S3 = mac("02:00:00:00:4c:03")
O = mac("02:00:00:00:4c:05")    # originator of a relayed DENM; never transmits

def add_station(m, sid, lat, lon, st=5):
    p.POS[m] = dict(lat=p.deg(lat), lon=p.deg(lon), speed=1000, heading=900, station_type=st)
    p.IDS[m] = sid
    p.ALT[m] = 0

add_station(S1, 0xa1000001, -45.0, -130.0)
add_station(S2, 0xa2000002, -45.5, -130.5)
add_station(S3, 0xa3000003, -46.0, -131.0, st=15)
add_station(O, 0xa5000005, -46.5, -131.5)

# The flood's rotating addresses
FLOOD = [mac("02:00:00:01:%02x:%02x" % (i >> 8, i & 0xff)) for i in range(200)]
for i, m in enumerate(FLOOD):
    add_station(m, 0xb0000000 + i, -47.0, -132.0)

# Event position (degrees), apart from every station
EVENT = (-45.2, -130.2)

# TimestampIts of a packet time: ms since 2004-01-01 UTC with the 5 leap seconds since
ITS_EPOCH = 1072915200 - 5

def its_ms(off_s):
    return int(round((p.T0 + off_s - ITS_EPOCH) * 1000))

def denm(tx, seq, det, ref=None, orig=None, validity=None, termination=None, cause=2, subcause=3,
        event=EVENT):
    ev = u.pos(lat=p.deg(event[0]), lon=p.deg(event[1]), altitude=0)
    o = orig or tx
    v = u.denm("x", station=p.IDS[tx], action_station=p.IDS[o], seq=seq, detection=its_ms(det),
            reference=its_ms(det if ref is None else ref), termination=termination, validity=validity,
            p=ev, st=p.POS[o]["station_type"], cause=cause, subcause=subcause, situation=True)
    return bytes.fromhex(v["pdu"])

def frame(t_s, tx, body=None, port=2002, seq=0, origin=None, ht=5, mhl=1):
    return (int(round(t_s * 1_000_000)), p.OCB_MHZ, -55,
            p.ocb(tx, p.gn(tx, origin=origin, port=port, body=body, ht=ht, mhl=mhl), seq))

def cam(t_s, tx, seq):
    return frame(t_s, tx, port=2001, seq=seq)

# 20 m north of the event position
MOVED_20M = (EVENT[0] + 0.00018, EVENT[1])

def build(name):
    f = []
    if name == "hz_life":
        f.append(frame(0, S1, denm(S1, 1, 0), seq=1))
        f.append(frame(1, S1, denm(S1, 1, 0), seq=2))
        f.append(frame(2, S1, denm(S1, 1, 0), seq=3))
        f.append(frame(3, S1, denm(S1, 1, 0, ref=3, cause=9), seq=4))
        f.append(frame(4, S1, denm(S1, 1, 0, ref=4, cause=9), seq=5))
        f.append(frame(5, S1, denm(S1, 1, 0, ref=5, cause=9, event=MOVED_20M), seq=6))
        f.append(frame(6, S1, denm(S1, 2, 6, validity=120, cause=3, subcause=1), seq=7))
        f.append(frame(10, S1, denm(S1, 1, 0, ref=10, validity=300, termination=0, cause=9), seq=8))
        f.append(frame(11, S1, denm(S1, 1, 0, ref=10, validity=300, termination=0, cause=9), seq=9))
    elif name == "hz_expire":
        f.append(frame(0, S1, denm(S1, 1, 0, validity=5), seq=1))
        for i in range(1, 9):
            f.append(cam(i, S1, 10 + i))
        f.append(frame(8, S1, denm(S1, 2, 8, validity=4), seq=2))
    elif name == "hz_negate":
        f.append(frame(0, S1, denm(S1, 1, 0), seq=1))
        f.append(frame(2, S2, denm(S2, 1, 0, ref=2, orig=S1, termination=1), seq=1))
        f.append(frame(3, S2, denm(S2, 7, 0, ref=3, orig=S1, termination=0), seq=2))
    elif name == "hz_relayed":
        # S2 relays O's GeoBroadcast; S3 repeats O's warning in a packet of its own
        f.append(cam(0, S2, 1))
        f.append(frame(1, S2, denm(O, 4, 1), origin=O, ht=4, mhl=3, seq=2))
        f.append(frame(2, S3, denm(S3, 5, 2, orig=O), seq=1))
    elif name == "hz_replay":
        f.append(frame(0, S1, denm(S1, 1, -7200, validity=600), seq=1))
        f.append(frame(0.5, S1, denm(S1, 2, 3600), seq=2))
        f.append(frame(1, S1, denm(S1, 3, 1), seq=3))
        f.append(frame(2, S1, denm(S1, 3, 1, ref=2, cause=9), seq=4))
        f.append(frame(3, S1, denm(S1, 3, 1, ref=1.5, cause=1), seq=5))
    elif name == "hz_over":
        f.append(frame(0, S1, denm(S1, 1, 0, validity=600), seq=1))
        f.append(frame(4, S1, denm(S1, 1, 0, ref=4, validity=2), seq=2))
        f.append(frame(5, S1, denm(S1, 1, 0, ref=3, validity=600), seq=3))
    elif name == "hz_ahead":
        p.T0 = int(time.time()) - 5
        f.append(frame(0, S1, denm(S1, 1, 0, validity=120), seq=1))
        f.append(cam(200, S2, 1))
        f.append(frame(200.05, S2, denm(S2, 1, 0, ref=1, orig=S1, validity=120, cause=9), seq=2))
        f.append(frame(51, S2, denm(S2, 2, 1, validity=2), seq=3))
        f.append(frame(200.1, S2, denm(S2, 1, 0, ref=1, orig=S1, validity=120, cause=9), seq=4))
        f.append(frame(60, S1, denm(S1, 1, 0, ref=1, validity=120, cause=9), seq=2))
    elif name in ("hz_flood", "hz_cap"):
        for i in range(100):
            f.append(frame(i * 0.01, S1, denm(S1, i, 0), seq=i))
        for i, m in enumerate(FLOOD):
            f.append(frame(1 + i * 0.01, m, denm(m, 1, 1), seq=1))
    elif name == "hz_revoke":
        f.append(frame(0, S1, denm(S1, 1, 0), seq=1))
        f.append(frame(0.5, S2, denm(S2, 1, 0), seq=1))
        for i in range(3):
            f.append((1_000_000 + i * 102_400, p.AP_MHZ, -60, p.beacon(S1, 100 + i)))
    elif name == "hz_off":
        f.append(frame(0, S1, denm(S1, 1, 0, validity=90), seq=1))
    else:
        raise SystemExit("unknown scenario " + name)
    return {"0": (127, f)}

if __name__ == "__main__":
    p.write(sys.argv[2], sys.argv[1], build(sys.argv[1]), in_order=sys.argv[1] != "hz_ahead")
