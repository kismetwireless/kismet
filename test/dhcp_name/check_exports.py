# Strict checks of the KML, GPX and WiGLE CSV that kismetdb_to_kml, _gpx and _wiglecsv made from
# a test run's log: UTF-8, well-formed XML, a WiGLE pre-header, the same column count on every
# row and no formula prefix in the name column.  Used by run.sh and link_run.sh.
#
# Usage: check_exports.py <dir holding out.kml, out.gpx and out.wiglecsv> <label>
import csv, io, os, sys
import xml.etree.ElementTree as ET

def main():
    if len(sys.argv) != 3:
        sys.exit("usage: check_exports.py <dir> <label>")
    d, mode = sys.argv[1], sys.argv[2]
    bad = 0
    for f in ("out.kml", "out.gpx"):
        raw = open(os.path.join(d, f), "rb").read()
        raw.decode("utf-8", "strict")
        root = ET.fromstring(raw)
        print("%s %s: %d bytes, %d elements, strict XML" % (mode, f, len(raw), sum(1 for _ in root.iter())))
    text = open(os.path.join(d, "out.wiglecsv"), "rb").read().decode("utf-8", "strict")
    lines = text.splitlines()
    if not lines or not lines[0].startswith("WigleWifi-"):
        print("%s csv: no pre-header" % mode)
        return 1
    rows = list(csv.reader(io.StringIO("\n".join(lines[1:]))))
    for r in rows[1:]:
        if len(r) != len(rows[0]):
            print("%s csv: %d columns, header has %d: %r" % (mode, len(r), len(rows[0]), r))
            bad += 1
        elif r[1][:1] in ("=", "+", "-", "@"):
            print("%s csv: formula prefix in %r" % (mode, r[1]))
            bad += 1
    print("%s out.wiglecsv: %d rows of %d columns, types %s" % (mode, len(rows) - 1, len(rows[0]),
        sorted(set(r[-1] for r in rows[1:]))))
    return 1 if bad else 0

if __name__ == "__main__":
    sys.exit(main())
