"""Build log_tools/kismetdb_to_kml and log_tools/kismetdb_to_gpx, then run
python3 -I test/kismetdb_location/export_test.py. Optionally pass a baseline
build directory to compare the complete XML and diagnostics byte for byte.
"""

from contextlib import closing
import json
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET

TREE = Path(__file__).resolve().parents[2]
MAC = "02:00:00:00:AA:01"
CELL = "02:00:00:00:AA:02"
WIFI = "IEEE802.11"
NAME = "A<&> device"


def make_log(path, version):
    scale = 100000 if version < 5 else 1
    with closing(sqlite3.connect(path)) as db:
        db.executescript("""
            CREATE TABLE KISMET (db_version INT);
            CREATE TABLE devices (phyname TEXT, devmac TEXT, device BLOB,
                min_lat REAL, min_lon REAL, max_lat REAL, max_lon REAL,
                avg_lat REAL, avg_lon REAL, reported_avg_lat REAL, reported_avg_lon REAL);
            CREATE TABLE snapshots (lat REAL, lon REAL, snaptype TEXT);
        """)
        db.execute("INSERT INTO KISMET VALUES (?)", (version,))
        db.execute("INSERT INTO snapshots VALUES (?, ?, 'GPS')", (scale, -30 * scale))

        def device(phy, mac, name, reports=False):
            obj = {"kismet.device.base.commonname": name, "kismet.device.base.phyname": phy,
                   "kismet.device.base.channel": "1", "kismet.device.base.crypt": "Open"}
            if reports:
                obj["kismet.device.base.reported_location"] = {}
            db.execute("INSERT INTO devices (phyname, devmac, device, avg_lat, avg_lon, "
                       "reported_avg_lat, reported_avg_lon) VALUES (?, ?, ?, ?, ?, ?, ?)",
                       (phy, mac, json.dumps(obj).encode(), 2 * scale, -32 * scale,
                        3 if reports else 0, -33 if reports else 0))

        device(WIFI, MAC, NAME)
        device("BTLE", MAC, "beacon", True)
        device("IEEE802.3", MAC, "wired")
        device("Cellular", CELL, "cell")
        device(WIFI, CELL, "unseen")
        db.execute("INSERT INTO devices (phyname, devmac, device) VALUES ('bad', ?, '{')", (CELL,))

        for table, addr in (("packets", "sourcemac"), ("data", "devmac")):
            columns = ["phyname TEXT", addr + " TEXT", "lat REAL", "lon REAL"]
            if version >= 5:
                columns.append("alt REAL")
            if version >= 11:
                columns.extend(["reported_lat REAL", "reported_lon REAL", "reported_alt REAL"])
            db.execute(f"CREATE TABLE {table} ({', '.join(columns)})")

        def sample(table, phy, lat, lon, alt, reported=(0, 0, 0), mac=MAC):
            row = [phy, mac, lat * scale, lon * scale]
            if version >= 5:
                row.append(alt)
            if version >= 11:
                row.extend(reported)
            db.execute(f"INSERT INTO {table} VALUES ({','.join('?' for _ in row)})", row)

        sample("packets", WIFI, 1, -30, 0, (8, -39, 11))
        sample("packets", WIFI, 2, 0, 50)
        sample("packets", WIFI, 9, -30, 15, mac=MAC.lower())
        sample("packets", "IEEE802.3", 7, -31, 15)
        sample("packets", "BTLE", 4, -34, 4, (6, -36, 24))
        sample("data", WIFI, 3, -32, 20)
        sample("data", "BTLE", 0, 0, 0, (8, -38, 0))
        sample("data", "BTLE", 6, -36, 8)
        sample("data", "orphan", 8, -34, 6)
        db.commit()


def export(tree, fmt, path, options):
    cmd = [tree / "log_tools" / ("kismetdb_to_" + fmt), "-i", path, "-o", "-", "-s", *options]
    run = subprocess.run(cmd, capture_output=True, timeout=30, check=True)
    return run.stdout, run.stderr


def points(fmt, raw):
    root = ET.fromstring(raw.decode("utf-8", "strict"))
    result = []
    if fmt == "gpx":
        track = root.find("trk/trkseg/trkpt")
        assert float(track.get("lat")) == 1 and float(track.get("lon")) == -30
        for node in root.findall("wpt"):
            result.append((node.findtext("name"), float(node.get("lat")),
                           float(node.get("lon")), float(node.findtext("ele"))))
    else:
        # Colors are aabbggrr with no '#', and a style in the same file is linked with one
        styles = {"#" + node.get("id") for node in root.findall(".//{*}Style")}
        for node in root.findall(".//{*}color"):
            assert re.fullmatch("[0-9a-fA-F]{8}", node.text), node.text
        for node in root.findall(".//{*}styleUrl"):
            assert node.text in styles, node.text
        for node in root.findall(".//{*}Placemark"):
            lon, lat, alt = map(float, node.findtext("{*}Point/{*}coordinates").split(","))
            result.append((node.findtext("{*}name"), lat, lon, alt))
    return result


def check(path, version, baseline):
    wifi = (NAME, 2, -31, 20 if version >= 5 else 0)
    heard = ("beacon", 5, -35, 6 if version >= 5 else 0)
    beacon = ("beacon", 7, -37, 24) if version >= 11 else heard
    cell = ("cell", 2, -32, 0)
    cases = [
        ([], [wifi, beacon, cell]),
        (["--heard-at"], [wifi, heard, cell]),
        (["-e", "1,-30,5", "-e", "2,-32,5"], [(NAME, 3, -32, wifi[3]), beacon]),
        (["--basic-location"], [(NAME, 2, -32, 0),
                                ("beacon", 3, -33, 0) if version >= 11 else ("beacon", 2, -32, 0),
                                ("wired", 2, -32, 0), cell, ("unseen", 2, -32, 0)]),
    ]
    for fmt in ("kml", "gpx"):
        for options, expected in cases + ([(["--group"], [wifi, beacon, cell])] if fmt == "kml" else []):
            raw, err = export(TREE, fmt, path, options)
            verbose = export(TREE, fmt, path, ["-v", *options])
            assert verbose[0] == raw
            if baseline:
                assert (raw, err) == export(baseline, fmt, path, options), (fmt, version, options)
                assert verbose == export(baseline, fmt, path, ["-v", *options]), (fmt, version, options)
            actual = points(fmt, raw)
            if "--group" in options:
                actual, expected = sorted(actual), sorted(expected)
            assert actual == expected, (fmt, version, options, actual)
            if "--basic-location" not in options:
                assert b"No packets with GPS info for 'unseen'" in err
                assert b"Could not process device info" in err


def check_missing_table(path, table):
    make_log(path, 12)
    with closing(sqlite3.connect(path)) as db:
        db.execute(f"DROP TABLE {table}")
        db.commit()
    for fmt in ("kml", "gpx"):
        if fmt == "kml" and table == "snapshots":
            continue
        tool = TREE / "log_tools" / ("kismetdb_to_" + fmt)
        out = path.with_suffix("." + fmt)
        out.write_bytes(b"previous export")
        run = subprocess.run([tool, "-s", "-f", "-i", path, "-o", out], capture_output=True, timeout=30)
        assert run.returncode == 1 and out.read_bytes() == b"previous export", (fmt, table, run.returncode)


def check_data_only(path, baseline):
    with closing(sqlite3.connect(path)) as db:
        db.execute("DELETE FROM packets")
        db.commit()
    for fmt in ("kml", "gpx"):
        raw, err = export(TREE, fmt, path, [])
        if baseline:
            assert (raw, err) == export(baseline, fmt, path, [])
        assert points(fmt, raw) == [(NAME, 3, -32, 20), ("beacon", 8, -38, 0), ("cell", 2, -32, 0)]

    # SQLite can compare nonnumeric text unequal to zero, then read it as
    # zero. Do not let such records shift a valid point.
    with closing(sqlite3.connect(path)) as db:
        db.execute("INSERT INTO data (phyname, devmac, lat, lon) VALUES (?, ?, 'bad', -35)", (WIFI, MAC))
        db.commit()
    for fmt in ("kml", "gpx"):
        assert points(fmt, export(TREE, fmt, path, [])[0])[0] == (NAME, 3, -32, 20)

    with closing(sqlite3.connect(path)) as db:
        db.execute("DELETE FROM data")
        db.commit()
    for fmt in ("kml", "gpx"):
        tool = TREE / "log_tools" / ("kismetdb_to_" + fmt)
        out = path.with_suffix("." + fmt)
        run = subprocess.run([tool, "-s", "-i", path, "-o", out], capture_output=True, timeout=30)
        assert run.returncode == 1 and b"No usable packets" in run.stderr and not out.exists()


if __name__ == "__main__":
    baseline = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else None
    with tempfile.TemporaryDirectory(prefix="kismet-location-") as tmp:
        for version in (4, 5, 10, 11, 12):
            path = Path(tmp) / f"v{version}.kismet"
            make_log(path, version)
            check(path, version, baseline)
        check_data_only(path, baseline)
        for table in ("data", "devices", "packets", "snapshots"):
            check_missing_table(Path(tmp) / f"missing-{table}.kismet", table)
    print("KML and GPX location tests passed")
