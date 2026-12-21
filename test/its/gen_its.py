# Synthetic ITS-G5 GeoNetworking vectors for its_geonet (the GN/BTP/1609.2 envelope parser).
# Station MACs are locally administered (02:00:00:00:4a:xx), positions are in the open South
# Pacific, station ids and timestamps are made up.  Nothing here comes from a capture.
#
# Usage: gen_its.py [--pcap out.pcap] [--manifest out.json] [--header out.h] [--seeds DIR]
#
#   --pcap      one 802.11 OCB QoS data frame per vector (DLT 105, no FCS)
#   --manifest  the fields each vector was built with, for check_tshark.py
#   --header    the C++ vectors and expected parse results (test/its/its_vectors.h)
#   --seeds     one file per vector, from the GN basic header, for the fuzz harness
#
# The expected results are computed from what the generator built, not by parsing, and
# check_tshark.py compares them with tshark's decode so the generator and parser can't agree
# on a mistake.
import json, os, struct, sys

def mac(s): return bytes.fromhex(s.replace(":", ""))
def macs(b): return ":".join("%02x" % x for x in b)

BC = mac("ff:ff:ff:ff:ff:ff")
STA1 = mac("02:00:00:00:4a:01")
STA2 = mac("02:00:00:00:4a:02")
STA3 = mac("02:00:00:00:4a:03")

# Open ocean: 30 S 140 W, in 1/10 micro degree
LAT = -300000000
LON = -1400000000

# Not a valid CAM; tshark runs with the ITS PDU dissectors off and sees it as data
BODY = bytes([0x02, 0x02, 0x12, 0x34, 0x56, 0x78]) + bytes(range(0x10, 0x30))

HT_LEN = {(1, 0): 24, (2, 0): 48, (3, 0): 44, (3, 1): 44, (3, 2): 44, (4, 0): 44, (4, 1): 44,
        (4, 2): 44, (5, 0): 28, (5, 1): 28, (6, 0): 36, (6, 1): 48}

STATUS = ["ok", "not_gn", "truncated", "bad_version", "secured_undecoded", "unknown_header"]

def gn_addr(manual, st, mid):
    return bytes([(manual << 7) | (st << 2), 0x00]) + mid

def long_pv(p):
    return (gn_addr(p["manual"], p["station_type"], p["mid"]) +
            struct.pack(">Iii", p["tst"], p["lat"], p["lon"]) +
            struct.pack(">HH", (p["pai"] << 15) | (p["speed"] & 0x7fff), p["heading"]))

def short_pv(mid):
    return gn_addr(0, 5, mid) + struct.pack(">Iii", 0x0abcdef0, LAT + 1000, LON + 1000)

def pv(mid, **kw):
    p = dict(manual=0, station_type=5, mid=mid, tst=0x12345678, lat=LAT, lon=LON, pai=1,
            speed=1389, heading=900)
    p.update(kw)
    return p

def ext_header(ht, hst, so):
    sn = struct.pack(">HH", 0x0102, 0)
    if ht == 1:
        return long_pv(so)
    if ht == 5 and hst == 0:
        return long_pv(so) + bytes(4)
    if ht == 5:
        return sn + long_pv(so)
    if ht == 2:
        return sn + long_pv(so) + short_pv(STA3)
    if ht in (3, 4):
        # A circle has only a radius (distance a)
        if hst == 0:
            return sn + long_pv(so) + struct.pack(">iiHHHH", LAT, LON, 1000, 0, 0, 0)
        return sn + long_pv(so) + struct.pack(">iiHHHH", LAT, LON, 1000, 500, 45, 0)
    if ht == 6 and hst == 0:
        return sn + long_pv(so) + gn_addr(0, 5, STA3)
    if ht == 6:
        return sn + long_pv(so) + short_pv(STA3)
    # Undefined HT: some bytes so only the HT is wrong
    return bytes(48)

def oer_len(n):
    if n < 0x80:
        return bytes([n])
    if n < 0x100:
        return bytes([0x81, n])
    return bytes([0x82, n >> 8, n & 0xff])

# HeaderInfo (generationTime present, psid), digest signer, x-only P-256 signature
def signed_trailer(psid):
    p = psid.to_bytes(max(1, (psid.bit_length() + 7) // 8), "big")
    return (bytes([0x40]) + bytes([len(p)]) + p + struct.pack(">Q", 0x0000060504030201) +
            bytes([0x80]) + bytes([0xa5] * 8) +
            bytes([0x80, 0x80]) + bytes([0x11] * 32) + bytes([0x22] * 32))

def frame(tx, llc_gn):
    return (bytes([0x88, 0x00, 0x00, 0x00]) + BC + tx + BC + struct.pack("<HH", 0x0010, 0x0000) +
            llc_gn)

LLC_OFFSET = 26
SNAP = bytes([0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00])

def build(name, ht=5, hst=0, tx=STA1, so=None, version=1, rhl=1, mhl=1, ch_nh=2,
        ports=(2001, 0), body=BODY, pl=None, extra=b"", sec=None, psid=36, hash_id=0,
        preamble=0x40, sec_len=None, cut=None, origin=None, ethertype=0x8947, raw=None,
        expect=None, hostile=False):
    so = so or pv(tx)
    btp = struct.pack(">HH", *ports) if ch_nh in (1, 2) else b""
    payload = btp + body
    pl_wire = len(payload) if pl is None else pl
    inner = (bytes([ch_nh << 4, (ht << 4) | hst, 0x02, 0x80]) + struct.pack(">H", pl_wire) +
            bytes([mhl, 0x00]) + ext_header(ht, hst, so) + payload + extra)

    bh_nh = 2 if sec else 1
    bh = bytes([(version << 4) | bh_nh, 0x00, 0x50, rhl])
    inner_wire = len(inner) if sec_len is None else sec_len
    if sec == "unsecured":
        env = bytes([0x03, 0x80]) + oer_len(inner_wire)
        gn = bh + env + inner
    elif sec == "signed":
        env = bytes([0x03, 0x81, hash_id, preamble, 0x03, 0x80]) + oer_len(inner_wire)
        gn = bh + env + inner + signed_trailer(psid)
    else:
        env = b""
        gn = bh + inner
    if raw is not None:
        gn = raw
    if cut is not None:
        gn = gn[:cut]

    v = {"name": name, "tx": macs(tx), "gn": gn.hex(), "hostile": hostile,
            "llc": (SNAP + struct.pack(">H", ethertype) + gn).hex()}

    if expect is not None:
        v["expect"] = expect
        return v

    inner_off = len(bh) + len(env)
    avail = len(gn) - inner_off
    if sec:
        region = min(inner_wire, avail)
    else:
        region = avail
    hdr = 8 + HT_LEN[(ht, hst)]
    assert region >= hdr, name
    after = region - hdr
    e = {"st": "ok", "version": version, "bh_nh": bh_nh, "rhl": rhl, "ch_nh": ch_nh, "ht": ht,
            "hst": hst, "mhl": mhl, "pl_wire": pl_wire, "so_pv_valid": 1}
    e.update({k: so[k] for k in ("manual", "station_type", "tst", "lat", "lon", "pai", "heading")})
    e["speed"] = so["speed"]
    e["mid"] = macs(so["mid"])
    e["payload_offset"] = inner_off + hdr
    e["payload_len"] = min(pl_wire, after)
    e["payload_cut"] = int(pl_wire > after)
    e["sec"] = sec or "none"
    if sec:
        e["sec_inner_wire"] = inner_wire
        e["sec_inner_cut"] = int(inner_wire > avail)
    if sec == "signed":
        e["hash_id"] = hash_id
        # HeaderInfo preamble, psid length byte, psid
        psid_end = inner_off + inner_wire + 2 + max(1, (psid.bit_length() + 7) // 8)
        psid_ok = inner_wire <= avail and (preamble & 0xa0) == 0 and len(gn) >= psid_end
        # With an OER length shorter than the data, HeaderInfo is read from inside the data;
        # what it finds there isn't modelled
        if sec_len is None or sec_len >= len(inner):
            e["psid_valid"] = int(psid_ok)
            if psid_ok:
                e["psid"] = psid
    else:
        e["psid_valid"] = 0
    if ch_nh in (1, 2):
        e["btp"] = "a" if ch_nh == 1 else "b"
        e["btp_valid"] = int(e["payload_len"] >= 4)
        if e["btp_valid"]:
            e["btp_dst_port"] = ports[0]
            e["btp_src_port" if ch_nh == 1 else "btp_dst_port_info"] = ports[1]
            e["pdu_offset"] = e["payload_offset"] + 4
            e["pdu_len"] = e["payload_len"] - 4
    else:
        e["btp"] = "none"
        e["btp_valid"] = 0
    if origin is None:
        origin = "invalid" if rhl > mhl else "forwarded" if rhl < mhl or so["mid"] != tx else "transmitter"
    e["origin"] = origin
    v["expect"] = e
    return v

def vectors():
    v = []
    # Every header type, unsecured
    v.append(build("beacon", ht=1, hst=0, ch_nh=0, body=b"", pl=0))
    v.append(build("shb_btpb_cam", ht=5, hst=0))
    v.append(build("shb_btpa", ht=5, hst=0, ch_nh=1, ports=(2001, 40000)))
    v.append(build("tsb_multi_forwarded", ht=5, hst=1, rhl=3, mhl=5, ports=(2002, 0)))
    v.append(build("tsb_multi_origin", ht=5, hst=1, rhl=5, mhl=5, ports=(2002, 0)))
    v.append(build("guc", ht=2, hst=0, rhl=10, mhl=10, ch_nh=1, ports=(2002, 2002)))
    for h in range(3):
        v.append(build("gac_%d" % h, ht=3, hst=h, rhl=10, mhl=10, ports=(2002, 0)))
        v.append(build("gbc_%d" % h, ht=4, hst=h, rhl=10, mhl=10, ports=(2002, 0)))
    v.append(build("ls_request", ht=6, hst=0, ch_nh=0, body=b"", pl=0, rhl=10, mhl=10))
    v.append(build("ls_reply", ht=6, hst=1, ch_nh=0, body=b"", pl=0, rhl=10, mhl=10))
    # 8 bytes aren't an IPv6 header; tshark calls it malformed, GN parses
    v.append(build("shb_ipv6_nh", ht=5, hst=0, ch_nh=3, body=bytes(8), hostile=True))

    # SO PV value edges: manual address, RSU type, negative speed, heading out of range
    v.append(build("pv_negative_speed", so=pv(STA1, manual=1, station_type=15, speed=-150,
            heading=3600, pai=0, tst=0xffffffff, lat=-900000000, lon=1800000000)))
    v.append(build("pv_heading_unknown", so=pv(STA1, heading=3601), hostile=True))
    v.append(build("pv_heading_max", so=pv(STA1, heading=0xffff), hostile=True))
    v.append(build("pv_speed_min", so=pv(STA1, speed=-16384, heading=0, lat=900000000,
            lon=-1800000000)))
    v.append(build("pv_speed_max", so=pv(STA1, speed=16383, heading=3599, station_type=31)))
    v.append(build("mid_not_tx", so=pv(STA2)))
    v.append(build("hop_invalid", ht=4, hst=0, rhl=9, mhl=5, hostile=True))

    # Lengths
    v.append(build("trailing_fcs", extra=bytes([0xde, 0xad, 0xbe, 0xef])))
    v.append(build("pl_past_capture", pl=200, hostile=True))
    v.append(build("pl_short_btp", body=b"", ports=(2001, 0), pl=2, hostile=True))
    v.append(build("pl_zero_btp", pl=0))
    v.append(build("pl_max", pl=0xffff, hostile=True))

    # Secured
    v.append(build("signed_cam", sec="signed"))
    v.append(build("signed_cam_psid_37", sec="signed", psid=37, ports=(2002, 0)))
    v.append(build("signed_psid_wide", sec="signed", psid=0x20408f))
    v.append(build("signed_hash_sha384", sec="signed", hash_id=1))
    v.append(build("unsecured_env", sec="unsecured"))
    # OER long form with one length byte (128-255), then two
    v.append(build("signed_long_oer", sec="signed", body=BODY * 3))
    v.append(build("signed_long_oer_2", sec="signed", body=BODY * 8))
    v.append(build("signed_ext_data_hash", sec="signed", preamble=0x60, hostile=True))
    v.append(build("signed_payload_ext", sec="signed", preamble=0xc0, hostile=True))
    v.append(build("signed_pl_past_inner", sec="signed", pl=300, hostile=True))
    v.append(build("signed_inner_past_capture", sec="signed", sec_len=250, hostile=True))
    v.append(build("signed_inner_short", sec="signed", body=BODY, sec_len=8 + 28 + 10,
            hostile=True))
    # Cut right after the HeaderInfo preamble, before psid
    v.append(build("signed_trailer_cut", sec="signed", hostile=True,
            cut=4 + 7 + 8 + 28 + 4 + len(BODY) + 1))
    v.append(build("unsecured_env_mid_not_tx", sec="unsecured", so=pv(STA2)))

    # Refused or undecoded
    def only(st, **kw):
        e = {"st": st}
        e.update(kw)
        return e

    good = bytes.fromhex(build("x", sec=None)["gn"])
    signed = bytes.fromhex(build("x", sec="signed")["gn"])
    v.append(build("version_2", raw=bytes([0x21]) + good[1:], hostile=True,
            expect=only("bad_version", version=2)))
    v.append(build("version_15", raw=bytes([0xf1]) + good[1:], hostile=True,
            expect=only("bad_version", version=15)))
    v.append(build("version_0", raw=bytes([0x01]) + good[1:],
            expect=only("ok", version=0, ht=5, hst=0, payload_len=len(BODY) + 4)))
    v.append(build("bh_nh_any", raw=bytes([0x10]) + good[1:], hostile=True,
            expect=only("unknown_header", bh_nh=0)))
    v.append(build("bh_nh_3", raw=bytes([0x13]) + good[1:], hostile=True,
            expect=only("unknown_header", bh_nh=3)))
    v.append(build("ht_any", raw=good[:5] + bytes([0x00]) + good[6:], hostile=True,
            expect=only("unknown_header", ht=0, hst=0)))
    v.append(build("ht_7", raw=good[:5] + bytes([0x70]) + good[6:], hostile=True,
            expect=only("unknown_header", ht=7)))
    v.append(build("beacon_hst_1", raw=good[:5] + bytes([0x11]) + good[6:], hostile=True,
            expect=only("unknown_header", ht=1, hst=1)))
    v.append(build("tsb_hst_2", raw=good[:5] + bytes([0x52]) + good[6:], hostile=True,
            expect=only("unknown_header", ht=5, hst=2)))
    v.append(build("ls_hst_2", raw=good[:5] + bytes([0x62]) + good[6:], hostile=True,
            expect=only("unknown_header", ht=6, hst=2)))
    v.append(build("sec_version_2", raw=signed[:4] + bytes([0x02]) + signed[5:], hostile=True,
            expect=only("secured_undecoded", sec="none")))
    v.append(build("sec_encrypted", raw=signed[:5] + bytes([0x82]) + signed[6:], hostile=True,
            expect=only("secured_undecoded", sec="none")))
    v.append(build("sec_cert_request", raw=signed[:5] + bytes([0x83]) + signed[6:], hostile=True,
            expect=only("secured_undecoded", sec="none")))
    v.append(build("sec_ext_choice", raw=signed[:5] + bytes([0x84]) + signed[6:], hostile=True,
            expect=only("secured_undecoded", sec="none")))
    v.append(build("sec_hash_long_enum", raw=signed[:6] + bytes([0x81]) + signed[7:], hostile=True,
            expect=only("secured_undecoded", sec="signed")))
    v.append(build("sec_no_data", raw=signed[:7] + bytes([0x20]) + signed[8:], hostile=True,
            expect=only("secured_undecoded", sec="signed")))
    v.append(build("sec_inner_version_2", raw=signed[:8] + bytes([0x02]) + signed[9:],
            hostile=True, expect=only("secured_undecoded", sec="signed")))
    # signedData inside signedData: one level only
    v.append(build("sec_nested_signed", raw=signed[:9] + bytes([0x81]) + signed[10:],
            hostile=True, expect=only("secured_undecoded", sec="signed")))
    v.append(build("sec_oer_indefinite", raw=signed[:10] + bytes([0x80]) + signed[11:],
            hostile=True, expect=only("secured_undecoded", sec="signed")))
    v.append(build("sec_oer_3_bytes", raw=signed[:10] + bytes([0x83, 0x00, 0x00, 0x60]) +
            signed[11:], hostile=True, expect=only("secured_undecoded", sec="signed")))
    v.append(build("sec_oer_cut", raw=signed[:10] + bytes([0x82, 0x00]), hostile=True,
            expect=only("truncated", sec="signed")))
    # A long form for a short length isn't canonical, but its bounds are still exact
    v.append(build("sec_oer_not_minimal", raw=signed[:10] + bytes([0x81]) + signed[10:],
            hostile=True, expect=only("ok", sec="signed", sec_inner_wire=signed[10],
            sec_inner_cut=0, payload_offset=12 + 36, payload_len=len(BODY) + 4, psid_valid=1,
            psid=36)))
    v.append(build("empty", raw=b"", hostile=True, expect=only("truncated")))
    v.append(build("bh_only", raw=good[:4], hostile=True, expect=only("truncated", version=1)))
    v.append(build("ch_cut", raw=good[:4 + 7], hostile=True, expect=only("truncated")))
    v.append(build("ext_cut", raw=good[:4 + 8 + 27], hostile=True,
            expect=only("truncated", ht=5, so_pv_valid=0)))
    v.append(build("wsmp_ethertype", ethertype=0x88dc, hostile=True, expect=only("not_gn")))
    return v

ENUMS = {
    "st": "its_gn::status::%s",
    "sec": {"none": "its_gn::security::none", "unsecured": "its_gn::security::unsecured_data",
            "signed": "its_gn::security::signed_data"},
    "btp": "its_gn::btp_type::%s",
    "origin": "its_gn::origin::%s",
}

def cxx_value(k, val):
    if k == "mid":
        return "0x%sLL" % val.replace(":", "")
    if k in ENUMS:
        m = ENUMS[k]
        return "ev(%s)" % (m[val] if isinstance(m, dict) else m % val)
    return "%d" % val

def wrap(items, indent, width=104):
    out, cur = [], indent
    for it in items:
        if len(cur) + len(it) + 1 > width and cur.strip():
            out.append(cur.rstrip())
            cur = indent
        cur += it + " "
    out.append(cur.rstrip())
    return out

def write_header(path, vs):
    lines = ["// Generated by test/its/gen_its.py --header; do not edit.",
            "// Synthetic vectors only: locally administered MACs, open-ocean positions.", "",
            "#ifndef __ITS_VECTORS_H__", "#define __ITS_VECTORS_H__", "",
            "#include <array>", "#include <cstdint>", "#include <vector>", "",
            "#include \"its_geonet.h\"", "",
            "struct its_expect {", "    const char *key;", "    int64_t value;", "};", "",
            "template<typename T>",
            "constexpr int64_t ev(T v) { return static_cast<int64_t>(v); }", "",
            "struct its_vector {", "    const char *name;", "    std::array<uint8_t, 6> tx;",
            "    bool hostile;",
            "    // LLC/SNAP header and GN packet in hex, as in the 802.11 OCB frame's body",
            "    const char *llc_hex;", "    std::vector<its_expect> expect;", "};", "",
            "inline const std::vector<its_vector> its_vectors = {"]
    for v in vs:
        tx = ", ".join("0x%02x" % x for x in mac(v["tx"]))
        lines.append("    {\"%s\", {%s}, %s," % (v["name"], tx, "true" if v["hostile"] else "false"))
        h = v["llc"]
        lines += ["        \"%s\"" % h[i:i + 96] for i in range(0, len(h), 96)]
        lines[-1] += ","
        items = ["{\"%s\", %s}," % (k, cxx_value(k, val)) for k, val in v["expect"].items()]
        body = wrap(items, "        ")
        body[0] = "        {" + body[0].lstrip()
        body[-1] = body[-1].rstrip(",") + "}},"
        lines += body
    lines += ["};", "", "#endif", ""]
    with open(path, "w") as f:
        f.write("\n".join(lines))

def write_pcap(path, vs):
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 105))
        for i, v in enumerate(vs):
            fr = frame(mac(v["tx"]), bytes.fromhex(v["llc"]))
            f.write(struct.pack("<IIII", 1_790_000_000 + i, 0, len(fr), len(fr)))
            f.write(fr)

def main():
    a = sys.argv[1:]
    opts = {}
    while a:
        k = a.pop(0)
        if k not in ("--pcap", "--manifest", "--header", "--seeds") or not a:
            print("usage: gen_its.py [--pcap F] [--manifest F] [--header F] [--seeds DIR]")
            return 2
        opts[k] = a.pop(0)
    vs = vectors()
    names = [v["name"] for v in vs]
    assert len(set(names)) == len(names)
    if "--header" in opts:
        write_header(opts["--header"], vs)
    if "--pcap" in opts:
        write_pcap(opts["--pcap"], vs)
    if "--manifest" in opts:
        with open(opts["--manifest"], "w") as f:
            json.dump({"dlt": 105, "llc_offset": LLC_OFFSET, "vectors": vs}, f, indent=1)
    if "--seeds" in opts:
        os.makedirs(opts["--seeds"], exist_ok=True)
        for v in vs:
            with open(os.path.join(opts["--seeds"], v["name"]), "wb") as f:
                f.write(bytes.fromhex(v["gn"]))
    return 0

if __name__ == "__main__":
    sys.exit(main())
