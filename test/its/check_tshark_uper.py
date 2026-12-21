# Compare gen_uper.py's CAM/DENM vectors with tshark's decode (Wireshark's dissector generated
# from the ETSI ASN.1), so a bit-width mistake in the writer and in its_uper can't agree.
#
#   gen_uper.py --pcap uper.pcap --manifest uper.json
#   check_tshark_uper.py uper.pcap uper.json [tshark binary]
#
# Run it in sbox (kismet-tshark image).  Every field a vector expects is compared with tshark's
# value where tshark decodes that message; vectors not marked hostile must also decode without a
# malformed or error-level expert item.
import json, subprocess, sys

# Expected key -> tshark fields, v2 names first; the first one tshark fills is used
POSITION = {
    "lat": ["its.latitude", "itsv1.latitude"],
    "lon": ["its.longitude", "itsv1.longitude"],
    "semi_major": ["its.semiMajorAxisLength", "its.semiMajorConfidence", "itsv1.semiMajorConfidence"],
    "semi_minor": ["its.semiMinorAxisLength", "its.semiMinorConfidence", "itsv1.semiMinorConfidence"],
    "semi_major_orientation": ["its.semiMajorAxisOrientation", "its.semiMajorOrientation",
        "itsv1.semiMajorOrientation"],
    "altitude": ["its.altitudeValue", "itsv1.altitudeValue"],
    "altitude_confidence": ["its.altitudeConfidence", "itsv1.altitudeConfidence"],
}

KEYS = {
    "protocol_version": ["its.protocolVersion"],
    "message_id": ["its.messageId"],
    "station_id": ["its.stationId"],
    "cam_generation_delta_time": ["cam.generationDeltaTime", "camv1.generationDeltaTime"],
    "cam_station_type": ["its.stationType", "camv1.stationType", "its.StationType", "itsv1.StationType"],
    "cam_heading": ["its.headingValue", "itsv1.headingValue"],
    "cam_heading_confidence": ["its.headingConfidence", "itsv1.headingConfidence"],
    "cam_speed": ["its.speedValue", "itsv1.speedValue"],
    "cam_speed_confidence": ["its.speedConfidence", "itsv1.speedConfidence"],
    "denm_action_station_id": ["its.originatingStationId", "itsv1.originatingStationID"],
    "denm_action_sequence": ["its.sequenceNumber", "itsv1.sequenceNumber"],
    "denm_detection_time": ["denm.detectionTime", "denmv1.detectionTime"],
    "denm_reference_time": ["denm.referenceTime", "denmv1.referenceTime"],
    "denm_termination": ["denm.termination", "denmv1.termination"],
    "denm_awareness_distance": ["denm.awarenessDistance", "denmv1.relevanceDistance"],
    "denm_traffic_direction": ["denm.awarenessTrafficDirection", "denmv1.relevanceTrafficDirection"],
    "denm_transmission_interval": ["denm.transmissionInterval", "denmv1.transmissionInterval"],
    "denm_station_type": ["denm.stationType", "denmv1.stationType"],
    "denm_information_quality": ["its.informationQuality", "denmv1.informationQuality",
        "itsv1.informationQuality", "denm.informationQuality"],
}
for k, f in POSITION.items():
    KEYS["cam_" + k] = f
    KEYS["denm_event_" + k] = f

# v2 sub cause codes are a field per CauseCodeChoice alternative; the ones the vectors use
V2_SUBCAUSE = {0: "its.reserved0", 1: "its.trafficCondition1", 2: "its.accident2",
        128: "its.reserved128"}

EXTRA = ["frame.number", "its.messageId", "cam.highFrequencyContainer", "camv1.highFrequencyContainer",
        "denm.validityDuration", "denmv1.validityDuration", "its.ccAndScc", "its.causeCode",
        "itsv1.causeCode", "its.subCauseCode", "itsv1.subCauseCode", "_ws.malformed",
        "_ws.expert.severity"]

SEV_ERROR = 8388608

def main():
    pcap, manifest = sys.argv[1], sys.argv[2]
    tshark = sys.argv[3] if len(sys.argv) > 3 else "/usr/bin/tshark"
    vs = json.load(open(manifest))["vectors"]

    fields = list(dict.fromkeys(EXTRA + [f for fl in KEYS.values() for f in fl] + list(V2_SUBCAUSE.values())))
    cmd = [tshark, "-n", "-r", pcap, "-T", "fields", "-E", "separator=\t", "-E", "occurrence=f"]
    for f in fields:
        cmd += ["-e", f]
    res = subprocess.run(cmd, capture_output=True, check=True, stdin=subprocess.DEVNULL)
    rows = [l.split("\t") for l in res.stdout.decode("utf-8", "strict").splitlines()]
    if len(rows) != len(vs):
        print("FAIL frame count: tshark %d, vectors %d" % (len(rows), len(vs)))
        return 1

    bad = compared = clean = 0
    for row, v in zip(rows, vs):
        got = dict(zip(fields, row + [""] * (len(fields) - len(row))))
        e = v["expect"]
        errs = []

        def val(names):
            for n in names:
                if got[n] != "":
                    return int(got[n], 0)
            return None

        if not v["hostile"]:
            sev = [int(s) for s in got["_ws.expert.severity"].split(",") if s]
            if got["_ws.malformed"] or any(s >= SEV_ERROR for s in sev):
                errs.append("malformed or error expert info")
            else:
                clean += 1

        if got["its.messageId"] != "":
            for k, names in KEYS.items():
                if k not in e:
                    continue
                t = val(names)
                # An absent optional field is absent in tshark too
                want = e[k] if e.get(k + "_present", 1) else None
                compared += 1
                if t != want:
                    errs.append("%s: tshark %r, want %r" % (k, t, want))

            if e.get("cam_hf_valid"):
                t = val(["cam.highFrequencyContainer", "camv1.highFrequencyContainer"])
                if t != (0 if e["cam_hf_vehicle"] else 1):
                    errs.append("hf choice: tshark %r" % t)

            if e.get("denm_management_valid"):
                t = val(["denm.validityDuration", "denmv1.validityDuration"])
                if (t if t is not None else 600) != e["denm_validity_duration"]:
                    errs.append("validity: tshark %r, want %r" % (t, e["denm_validity_duration"]))

            if e.get("denm_situation_valid"):
                if e["protocol_version"] == 1:
                    c = val(["itsv1.causeCode", "its.causeCode"])
                    s = val(["itsv1.subCauseCode", "its.subCauseCode"])
                else:
                    c = val(["its.ccAndScc"])
                    s = val([V2_SUBCAUSE[e["denm_cause"]], "its.subCauseCode"])
                compared += 2
                if c != e["denm_cause"] or s != e["denm_subcause"]:
                    errs.append("cause: tshark %r/%r, want %r/%r" % (c, s, e["denm_cause"], e["denm_subcause"]))

        if errs:
            bad += 1
            print("FAIL frame %s %s: %s" % (got["frame.number"], v["name"], "; ".join(errs)))

    print("tshark: %d vectors, %d fields compared, %d clean non-hostile, %d failed" %
            (len(vs), compared, clean, bad))
    return 1 if bad else 0

if __name__ == "__main__":
    sys.exit(main())
