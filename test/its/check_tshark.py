# Compare gen_its.py's vectors with tshark's GeoNetworking/BTP/IEEE 1609.2 decode, so a
# generator bug and an its_geonet bug can't agree.
#
#   gen_its.py --pcap its.pcap --manifest its.json
#   check_tshark.py its.pcap its.json [tshark binary]
#
# Run it in sbox (kismet-tshark image).  The ITS PDU dissectors are turned off: the bodies
# aren't valid CAMs.  Every vector the parser decodes (status ok) has its header fields compared;
# vectors not marked hostile must also decode without a malformed or error-level expert item.
# tshark decodes the payload of a 1609.2 envelope only for a psid it knows (36, 37), so
# unsecured envelopes and other psids are reported as not checked.
import json, subprocess, sys

FIELDS = ["frame.number", "geonw.bh.version", "geonw.bh.nh", "geonw.bh.rhl", "geonw.ch.nh",
        "geonw.ch.htype", "geonw.ch.plength", "geonw.ch.mhl", "geonw.src_pos.addr.manual",
        "geonw.src_pos.addr.type", "geonw.src_pos.addr.mid", "geonw.src_pos.tst",
        "geonw.src_pos.lat", "geonw.src_pos.long", "geonw.src_pos.pai", "geonw.src_pos.speed",
        "geonw.src_pos.hdg", "btpa.dstport", "btpa.srcport", "btpb.dstport", "btpb.dstportinf",
        "ieee1609dot2.psid", "ieee1609dot2.hashId", "_ws.malformed", "_ws.expert.severity"]

SIMPLE = {"version": "geonw.bh.version", "rhl": "geonw.bh.rhl", "ch_nh": "geonw.ch.nh",
        "pl_wire": "geonw.ch.plength", "mhl": "geonw.ch.mhl", "manual": "geonw.src_pos.addr.manual",
        "station_type": "geonw.src_pos.addr.type", "tst": "geonw.src_pos.tst",
        "lat": "geonw.src_pos.lat", "lon": "geonw.src_pos.long", "pai": "geonw.src_pos.pai",
        "speed": "geonw.src_pos.speed", "heading": "geonw.src_pos.hdg",
        "hash_id": "ieee1609dot2.hashId"}

SEV_ERROR = 8388608

def first(v):
    return v.split(",")[0] if v else ""

def num(v):
    v = first(v)
    return int(v, 16) if v.startswith("0x") else int(v)

def main():
    pcap, manifest = sys.argv[1], sys.argv[2]
    tshark = sys.argv[3] if len(sys.argv) > 3 else "/usr/bin/tshark"
    vs = json.load(open(manifest))["vectors"]
    cmd = [tshark, "-n", "-r", pcap, "--disable-protocol", "its", "-T", "fields", "-E",
            "separator=\t", "-E", "occurrence=a", "-E", "aggregator=,"]
    for f in FIELDS:
        cmd += ["-e", f]
    res = subprocess.run(cmd, capture_output=True, check=True, stdin=subprocess.DEVNULL)
    rows = [l.split("\t") for l in res.stdout.decode("utf-8", "strict").splitlines()]
    if len(rows) != len(vs):
        print("FAIL frame count: tshark %d, vectors %d" % (len(rows), len(vs)))
        return 1

    bad = checked = clean = 0
    unchecked = []
    for row, v in zip(rows, vs):
        got = dict(zip(FIELDS, row + [""] * (len(FIELDS) - len(row))))
        e = v["expect"]
        errs = []

        if not v["hostile"]:
            sev = [int(s) for s in got["_ws.expert.severity"].split(",") if s]
            if got["_ws.malformed"] or any(s >= SEV_ERROR for s in sev):
                errs.append("malformed or error expert info")
            else:
                clean += 1

        # tshark shows the psid even when it doesn't decode the payload
        if "psid" in e and num(got["ieee1609dot2.psid"]) != e["psid"]:
            errs.append("psid: tshark %r, want %r" % (got["ieee1609dot2.psid"], e["psid"]))

        if e["st"] == "ok":
            if not got["geonw.ch.htype"]:
                unchecked.append(v["name"])
            else:
                checked += 1
                for k, f in SIMPLE.items():
                    if k in e and num(got[f]) != e[k]:
                        errs.append("%s: tshark %r, want %r" % (k, got[f], e[k]))
                if "ht" in e and num(got["geonw.ch.htype"]) != (e["ht"] << 4 | e["hst"]):
                    errs.append("ht/hst: tshark %r" % got["geonw.ch.htype"])
                if "bh_nh" in e and num(got["geonw.bh.nh"]) != e["bh_nh"]:
                    errs.append("bh_nh: tshark %r" % got["geonw.bh.nh"])
                if "mid" in e and first(got["geonw.src_pos.addr.mid"]) != e["mid"]:
                    errs.append("mid: tshark %r, want %r" % (got["geonw.src_pos.addr.mid"], e["mid"]))
                if e.get("btp_valid"):
                    pre = "btpa" if e["btp"] == "a" else "btpb"
                    if num(got[pre + ".dstport"]) != e["btp_dst_port"]:
                        errs.append("btp dst port: tshark %r" % got[pre + ".dstport"])
                    if e["btp"] == "a" and num(got["btpa.srcport"]) != e["btp_src_port"]:
                        errs.append("btp src port: tshark %r" % got["btpa.srcport"])
                    if e["btp"] == "b" and num(got["btpb.dstportinf"]) != e["btp_dst_port_info"]:
                        errs.append("btp port info: tshark %r" % got["btpb.dstportinf"])
                if e.get("psid_valid") == 0 and e.get("sec") == "signed" and got["ieee1609dot2.psid"] \
                        and not v["hostile"]:
                    errs.append("psid: tshark %r, parser none" % got["ieee1609dot2.psid"])

        if errs:
            bad += 1
            print("FAIL frame %s %s: %s" % (got["frame.number"], v["name"], "; ".join(errs)))

    print("tshark: %d vectors, %d decoded fields compared, %d clean non-hostile, %d failed" %
            (len(vs), checked, clean, bad))
    if unchecked:
        print("tshark: not decoded by tshark, not checked: %s" % ", ".join(unchecked))
    return 1 if bad else 0

if __name__ == "__main__":
    sys.exit(main())
