# Synthetic ITS PDUs (ASN.1 UPER) for its_uper: CAM v1/v2 and DENM v1/v2, written field by
# field from the ETSI ASN.1 (EN 302 637-2/-3, TS 103 900, TS 103 831, TS 102 894-2), plus
# out-of-range, extension and wrong-message cases.  Station ids, positions (open South Pacific)
# and times are made up.  Nothing here comes from a capture.
#
# Usage: gen_uper.py [--pcap out.pcap] [--manifest out.json] [--header out.h] [--seeds DIR]
#
#   --pcap      each PDU in an 802.11 OCB frame (SHB, BTP-B to the vector's port; DLT 105)
#   --manifest  the fields each vector was built with, for check_tshark_uper.py
#   --header    the C++ vectors and expected decode (test/its/its_uper_vectors.h)
#   --seeds     one file per vector for the fuzz harness: a byte picking the port from
#               FUZZ_PORTS (its_uper_fuzz.cc), then the PDU
#
# The expected results come from what was written, and check_tshark_uper.py compares them
# with Wireshark's generated ASN.1 decoder, so the writer and its_uper can't agree on a mistake.
import json, os, struct, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gen_its as g

class Bits:
    def __init__(self):
        self.b = []
        # Where its_uper stops reading
        self.stop = None

    def put(self, n, v):
        assert 0 <= v < (1 << n) or n == 0 and v == 0, (n, v)
        for i in range(n - 1, -1, -1):
            self.b.append((v >> i) & 1)

    def cint(self, lb, ub, v):
        # Constrained whole number: the offset from lb in bit_length(ub - lb) bits
        assert lb <= v <= ub, (lb, ub, v)
        self.put((ub - lb).bit_length(), v - lb)

    def bad(self, lb, ub, off):
        # An offset past ub that still fits the field's bits
        n = (ub - lb).bit_length()
        assert ub - lb < off < (1 << n), (lb, ub, off)
        self.put(n, off)

    def mark(self):
        self.stop = len(self.b)

    def data(self):
        bits = self.b + [0] * (-len(self.b) % 8)
        return bytes(int("".join(map(str, bits[i:i + 8])), 2) for i in range(0, len(bits), 8))

LAT = -300000000
LON = -1400000000

PORT_CAM, PORT_DENM, PORT_CPM = 2001, 2002, 2009
# its_uper_fuzz.cc's port table; the last port carries no decoded message
FUZZ_PORTS = [2001, 2002, 2003, 2004, 2006, 2009, 2018, 3000]
MSG_DENM, MSG_CAM, MSG_CPM = 1, 2, 14

def header(w, version, msg, station):
    w.cint(0, 255, version)
    w.cint(0, 255, msg)
    w.cint(0, 4294967295, station)

def refpos(w, p, bad=None):
    # A bad value ends the decode right after it
    if bad == "lat":
        w.bad(-900000000, 900000001, (1 << 31) - 1)
        w.mark()
        return
    w.cint(-900000000, 900000001, p["lat"])
    w.cint(-1800000000, 1800000001, p["lon"])
    w.cint(0, 4095, p["semi_major"])
    w.cint(0, 4095, p["semi_minor"])
    w.cint(0, 3601, p["semi_major_orientation"])
    if bad == "alt":
        w.bad(-100000, 800001, 900002)
        w.mark()
        return
    w.cint(-100000, 800001, p["altitude"])
    w.cint(0, 15, p["altitude_confidence"])

def pos(**kw):
    p = dict(lat=LAT, lon=LON, semi_major=100, semi_minor=50, semi_major_orientation=900,
            altitude=12345, altitude_confidence=3)
    p.update(kw)
    return p

def hf_tail(w, version):
    # The rest of BasicVehicleContainerHighFrequency, so tshark decodes a whole CAM:
    # driveDirection, vehicleLength (value, confidence), vehicleWidth, longitudinal
    # acceleration (value, confidence), curvature (value, confidence; v1's value is
    # -30000..30001), curvatureCalculationMode (extensible), yawRate (value, confidence)
    w.cint(0, 2, 0)
    w.cint(1, 1023, 45)
    w.cint(0, 4, 0)
    w.cint(1, 62, 18)
    w.cint(-160, 161, 5)
    w.cint(0, 102, 10)
    if version == 1:
        w.cint(-30000, 30001, 0)
    else:
        w.cint(-1023, 1023, 0)
    w.cint(0, 7, 7)
    w.put(1, 0)
    w.cint(0, 2, 2)
    w.cint(-32766, 32767, 0)
    w.cint(0, 8, 8)

def cam(name, version=2, station=0x12345678, gdt=12345, st=5, p=None, hf="vehicle",
        heading=900, heading_conf=10, speed=1389, speed_conf=5, params_ext=0, basic_ext=0,
        hf_ext=0, msg=MSG_CAM, port=PORT_CAM, bad=None, cut_bits=None, hostile=False):
    p = p or pos()
    w = Bits()
    e = {"kind": "cam"}
    header(w, version, msg, station)
    e.update(protocol_version=version, message_id=msg, station_id=station)
    if msg != MSG_CAM:
        w.mark()
        e.update(st="wrong_message", header_valid=0)
        return vec(name, port, w, e, hostile)
    e["header_valid"] = 1
    if version not in (1, 2):
        w.mark()
        # Something that isn't decoded follows
        w.put(16, 0xabcd)
        e["st"] = "unknown_version"
        return vec(name, port, w, e, hostile)

    w.cint(0, 65535, gdt)
    e.update(cam_generation_valid=1, cam_generation_delta_time=gdt)
    # CamParameters: extension bit, low frequency and special vehicle absent
    w.put(1, params_ext)
    w.put(2, 0)
    w.put(1, basic_ext)
    w.cint(0, 255, st)
    refpos(w, p, bad)
    if bad in ("lat", "alt"):
        e["st"] = "bad_value"
        return vec(name, port, w, e, hostile)
    e.update(cam_basic_valid=1, cam_station_type=st)
    e.update({"cam_" + k: v for k, v in p.items()})
    if basic_ext:
        w.mark()
        # One extension addition: presence bitmap of 1, an open type of 1 byte
        w.put(1, 0)
        w.put(6, 0)
        w.put(1, 1)
        w.put(8, 1)
        w.put(8, 0)
        e.update(st="ok", stopped_at_extension=1, cam_hf_valid=0)
        return vec(name, port, w, e, hostile)
    w.put(1, hf_ext)
    if hf_ext:
        w.mark()
        e.update(st="ok", stopped_at_extension=1, cam_hf_valid=0)
        return vec(name, port, w, e, hostile)
    if hf == "rsu":
        w.put(1, 1)
        w.mark()
        # RSUContainerHighFrequency: extension bit, protectedCommunicationZonesRSU absent
        w.put(2, 0)
        e.update(st="ok", stopped_at_extension=0, cam_hf_valid=1, cam_hf_vehicle=0)
        return vec(name, port, w, e, hostile)
    w.put(1, 0)
    w.put(7, 0)
    w.cint(0, 3601, heading) if bad != "heading" else w.bad(0, 3601, 4095)
    if bad == "heading":
        w.mark()
        e["st"] = "bad_value"
        return vec(name, port, w, e, hostile)
    if bad == "heading_conf":
        w.bad(1, 127, 127)
        w.mark()
        e["st"] = "bad_value"
        return vec(name, port, w, e, hostile)
    w.cint(1, 127, heading_conf)
    w.cint(0, 16383, speed)
    w.cint(1, 127, speed_conf)
    w.mark()
    hf_tail(w, version)
    if params_ext:
        # CamParameters' extension additions: a bitmap of 1 with nothing present
        w.put(1, 0)
        w.put(6, 0)
        w.put(1, 0)
    e.update(st="ok", stopped_at_extension=0, cam_hf_valid=1, cam_hf_vehicle=1,
            cam_heading=heading, cam_heading_confidence=heading_conf, cam_speed=speed,
            cam_speed_confidence=speed_conf)
    if cut_bits is not None:
        w.b = w.b[:cut_bits]
    return vec(name, port, w, e, hostile)

def denm(name, version=2, station=0x2a2a2a2a, action_station=0x2a2a2a2a, seq=7,
        detection=0x0123456789, reference=0x012345678a, termination=None, p=None,
        distance=None, direction=None, validity=None, interval=None, st=15, situation=True,
        quality=4, cause=2, subcause=3, mgmt_ext=0, location=0, msg=MSG_DENM, port=PORT_DENM,
        bad=None, hostile=False):
    p = p or pos(lat=LAT - 1000, lon=LON + 1000, altitude=500)
    w = Bits()
    e = {"kind": "denm"}
    header(w, version, msg, station)
    e.update(protocol_version=version, message_id=msg, station_id=station)
    if msg != MSG_DENM:
        w.mark()
        e.update(st="wrong_message", header_valid=0)
        return vec(name, port, w, e, hostile)
    e["header_valid"] = 1
    if version not in (1, 2):
        w.mark()
        w.put(16, 0xabcd)
        e["st"] = "unknown_version"
        return vec(name, port, w, e, hostile)

    w.put(1, int(situation))
    w.put(1, location)
    w.put(1, 0)
    w.put(1, mgmt_ext)
    for v in (termination, distance, direction, validity, interval):
        w.put(1, int(v is not None))
    w.cint(0, 4294967295, action_station)
    w.cint(0, 65535, seq)
    w.cint(0, 4398046511103, detection)
    w.cint(0, 4398046511103, reference)
    if termination is not None:
        w.cint(0, 1, termination)
    refpos(w, p)
    if distance is not None:
        w.cint(0, 7, distance)
    if direction is not None:
        w.cint(0, 3, direction)
    if validity is not None:
        if bad == "validity":
            w.bad(0, 86400, 86401)
            w.mark()
            e["st"] = "bad_value"
            e["denm_management_valid"] = 0
            return vec(name, port, w, e, hostile)
        w.cint(0, 86400, validity)
    if interval is not None:
        if bad == "interval":
            w.bad(1, 10000, 10000)
            w.mark()
            e["st"] = "bad_value"
            e["denm_management_valid"] = 0
            return vec(name, port, w, e, hostile)
        w.cint(1, 10000, interval)
    w.cint(0, 255, st)
    e.update(denm_management_valid=1, denm_action_station_id=action_station,
            denm_action_sequence=seq, denm_detection_time=detection, denm_reference_time=reference,
            denm_termination_present=int(termination is not None), denm_termination=termination or 0,
            denm_awareness_distance_present=int(distance is not None),
            denm_awareness_distance=distance or 0,
            denm_traffic_direction_present=int(direction is not None),
            denm_traffic_direction=direction or 0,
            denm_validity_duration=600 if validity is None else validity,
            denm_transmission_interval_present=int(interval is not None),
            denm_transmission_interval=interval or 0, denm_station_type=st,
            denm_situation_present=int(situation))
    e.update({"denm_event_" + k: v for k, v in p.items()})
    if mgmt_ext:
        w.mark()
        w.put(1, 0)
        w.put(6, 0)
        w.put(1, 1)
        w.put(8, 1)
        w.put(8, 0)
        e.update(st="ok", stopped_at_extension=1, denm_situation_valid=0)
        return vec(name, port, w, e, hostile)
    if not situation:
        w.mark()
        e.update(st="ok", stopped_at_extension=0, denm_situation_valid=0)
        return vec(name, port, w, e, hostile)
    # SituationContainer: extension bit, linkedCause and eventZone / eventHistory absent
    w.put(3, 0)
    w.cint(0, 7, quality)
    # v1 CauseCode has no extension marker; CauseCodeV2 has one
    if version == 1:
        w.cint(0, 255, cause)
    elif bad == "cause":
        w.put(1, 0)
        w.bad(0, 128, cause)
        w.mark()
        e["st"] = "bad_value"
        e["denm_situation_valid"] = 0
        return vec(name, port, w, e, hostile)
    else:
        w.put(1, 0)
        w.cint(0, 128, cause)
    w.cint(0, 255, subcause)
    w.mark()
    if location:
        # LocationContainer (extension bit, eventSpeed, eventPositionHeading and roadType
        # absent), traces with one empty path
        w.put(4, 0)
        w.put(4, 0)
        w.put(6, 0)
    e.update(st="ok", stopped_at_extension=0, denm_situation_valid=1,
            denm_information_quality=quality, denm_cause=cause, denm_subcause=subcause)
    return vec(name, port, w, e, hostile)

def vec(name, port, w, e, hostile):
    assert w.stop is not None, name
    e["bits_read"] = w.stop
    return {"name": name, "port": port, "pdu": w.data().hex(), "hostile": hostile, "expect": e}

def vectors():
    v = []
    v.append(cam("cam_v2_vehicle"))
    v.append(cam("cam_v1_vehicle", version=1, station=0x00000001, st=6, gdt=0))
    v.append(cam("cam_v2_rsu", st=15, hf="rsu", station=0xfffffffe))
    v.append(cam("cam_v1_rsu", version=1, st=15, hf="rsu"))
    v.append(cam("cam_v2_unavailable", p=pos(lat=900000001, lon=1800000001, semi_major=4095,
            semi_minor=4095, semi_major_orientation=3601, altitude=800001, altitude_confidence=15),
            heading=3601, heading_conf=127, speed=16383, speed_conf=127, gdt=65535,
            station=0xffffffff, st=0))
    v.append(cam("cam_v2_low", p=pos(lat=-900000000, lon=-1800000000, semi_major=0, semi_minor=0,
            semi_major_orientation=0, altitude=-100000, altitude_confidence=0),
            heading=0, heading_conf=1, speed=0, speed_conf=1, station=0, st=255))
    v.append(cam("cam_v2_params_ext", params_ext=1, hostile=True))
    v.append(cam("cam_v2_basic_ext", basic_ext=1, hostile=True))
    v.append(cam("cam_v2_hf_ext", hf_ext=1, hostile=True))
    v.append(cam("cam_v3", version=3, hostile=True))
    v.append(cam("cam_v0", version=0, hostile=True))
    v.append(cam("cam_msg_denm", msg=MSG_DENM, hostile=True))
    v.append(cam("cam_lat_bad", bad="lat", hostile=True))
    v.append(cam("cam_alt_bad", bad="alt", hostile=True))
    v.append(cam("cam_heading_bad", bad="heading", hostile=True))
    v.append(cam("cam_heading_conf_bad", bad="heading_conf", hostile=True))

    v.append(denm("denm_v2_full", termination=1, distance=5, direction=2, validity=86400,
            interval=10000))
    v.append(denm("denm_v2_min", situation=False, detection=0, reference=1 << 32))
    v.append(denm("denm_v2_ts_max", detection=(1 << 42) - 1, reference=(1 << 42) - 1, termination=0,
            interval=1, validity=0, quality=7, cause=128, subcause=255))
    v.append(denm("denm_v2_ts_2_32", detection=1 << 32, reference=(1 << 32) - 1, cause=0, subcause=0))
    v.append(denm("denm_v1_full", version=1, termination=0, distance=0, direction=3, validity=3600,
            interval=500, cause=97, subcause=1, quality=0, st=5))
    v.append(denm("denm_v1_cause_255", version=1, cause=255, subcause=255))
    v.append(denm("denm_v2_unavailable_pos", p=pos(lat=900000001, lon=1800000001, altitude=800001,
            altitude_confidence=15), situation=False))
    v.append(denm("denm_v2_mgmt_ext", mgmt_ext=1, hostile=True))
    v.append(denm("denm_v2_location", location=1, hostile=True))
    v.append(denm("denm_v2_cause_bad", bad="cause", cause=129, hostile=True))
    v.append(denm("denm_v2_cause_max_bits", bad="cause", cause=255, hostile=True))
    v.append(denm("denm_v2_validity_bad", validity=1, bad="validity", hostile=True))
    v.append(denm("denm_v2_interval_bad", interval=1, bad="interval", hostile=True))
    v.append(denm("denm_v3", version=3, hostile=True, situation=False))
    v.append(denm("denm_msg_cam", msg=MSG_CAM, hostile=True))

    # A CPM: header only
    w = Bits()
    header(w, 2, MSG_CPM, 0x0badcafe)
    w.mark()
    w.put(16, 0x1234)
    v.append(vec("cpm_header", PORT_CPM, w, {"st": "ok", "kind": "other", "header_valid": 1,
            "protocol_version": 2, "message_id": MSG_CPM, "station_id": 0x0badcafe}, True))
    w = Bits()
    header(w, 2, MSG_CAM, 0x0badcafe)
    w.mark()
    v.append(vec("cpm_msg_cam", PORT_CPM, w, {"st": "wrong_message", "kind": "other",
            "header_valid": 0, "message_id": MSG_CAM}, True))
    # A port whose messages aren't decoded: nothing read
    w = Bits()
    header(w, 2, MSG_CAM, 0x12345678)
    w.stop = 0
    v.append(vec("port_other", 3000, w, {"st": "not_decoded", "kind": "other", "header_valid": 0},
            True))
    w = Bits()
    w.mark()
    v.append(vec("cam_empty", PORT_CAM, w, {"st": "truncated", "kind": "cam", "header_valid": 0},
            True))
    # Ends inside the station id: what was read stops before it
    w = Bits()
    header(w, 2, MSG_CAM, 0x12345678)
    w.b = w.b[:40]
    w.stop = 16
    v.append(vec("cam_header_cut", PORT_CAM, w, {"st": "truncated", "kind": "cam",
            "header_valid": 0}, True))
    return v

ENUMS = {"st": "its_uper::status::%s", "kind": "its_uper::message::%s"}

def write_header(path, vs):
    lines = ["// Generated by test/its/gen_uper.py --header; do not edit.",
            "// Synthetic vectors only: made-up station ids, open-ocean positions.", "",
            "#ifndef __ITS_UPER_VECTORS_H__", "#define __ITS_UPER_VECTORS_H__", "",
            "#include <cstdint>", "#include <vector>", "",
            "#include \"its_uper.h\"", "",
            "struct uper_expect {", "    const char *key;", "    int64_t value;", "};", "",
            "struct uper_vector {", "    const char *name;", "    uint16_t port;", "    bool hostile;",
            "    const char *pdu_hex;", "    std::vector<uper_expect> expect;", "};", "",
            "inline const std::vector<uper_vector> uper_vectors = {"]
    for v in vs:
        lines.append("    {\"%s\", %d, %s," % (v["name"], v["port"], "true" if v["hostile"] else "false"))
        h = v["pdu"]
        lines += ["        \"%s\"" % h[i:i + 96] for i in range(0, len(h), 96)] or ["        \"\""]
        lines[-1] += ","
        items = []
        for k, val in v["expect"].items():
            if k in ENUMS:
                items.append("{\"%s\", static_cast<int64_t>(%s)}," % (k, ENUMS[k] % val))
            else:
                items.append("{\"%s\", %dLL}," % (k, val))
        body = g.wrap(items, "        ")
        body[0] = "        {" + body[0].lstrip()
        body[-1] = body[-1].rstrip(",") + "}},"
        lines += body
    lines += ["};", "", "#endif", ""]
    with open(path, "w") as f:
        f.write("\n".join(lines))

def llc(v):
    b = g.build("x", ports=(v["port"], 0), body=bytes.fromhex(v["pdu"]))
    return bytes.fromhex(b["llc"])

def write_pcap(path, vs):
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 105))
        for i, v in enumerate(vs):
            fr = g.frame(g.STA1, llc(v))
            f.write(struct.pack("<IIII", 1_790_000_000 + i, 0, len(fr), len(fr)))
            f.write(fr)

def main():
    a = sys.argv[1:]
    opts = {}
    while a:
        k = a.pop(0)
        if k not in ("--pcap", "--manifest", "--header", "--seeds") or not a:
            print("usage: gen_uper.py [--pcap F] [--manifest F] [--header F] [--seeds DIR]")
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
            json.dump({"vectors": vs}, f, indent=1)
    if "--seeds" in opts:
        os.makedirs(opts["--seeds"], exist_ok=True)
        for v in vs:
            sel = FUZZ_PORTS.index(v["port"]) if v["port"] in FUZZ_PORTS else len(FUZZ_PORTS) - 1
            with open(os.path.join(opts["--seeds"], v["name"]), "wb") as f:
                f.write(bytes([sel]) + bytes.fromhex(v["pdu"]))
    return 0

if __name__ == "__main__":
    sys.exit(main())
