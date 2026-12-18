"""Run with python3 -I test/kismetdb_packet/retention_test.py after building
kismet and kismet_cap_kismetdb. Uses local temporary logs and loopback HTTP.
"""

from contextlib import closing, contextmanager
import os
from pathlib import Path
import socket
import sqlite3
import sys
import tempfile
import time

TREE = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(TREE / "test/device_search"))
from run import server, strict, wait_up  # noqa: E402


def wait_for(fn):
    for _ in range(300):
        result = fn()
        if result:
            return result
        time.sleep(0.1)
    raise AssertionError("timed out waiting for " + fn.__name__)


@contextmanager
def logging_server(work, options=(), source=None):
    work.mkdir()
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    settings = ["logging.enabled=true", "logging.types=kismet", "logging.prefix=" + str(work),
                "logging.kismetdb.commit_interval=1", "kismet.packets.threads=1"]
    sources = [] if source is None else [str(source) + ":type=kismetdb,realtime=false"]
    srv = server(str(TREE), port, str(work), sources, settings + list(options))
    try:
        assert wait_up(srv)
        yield srv
    finally:
        if not srv.stop() or srv.proc.returncode != 0:
            raise RuntimeError("Kismet did not shut down cleanly")


def open_log(path):
    return closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=2))


def read_rows(path):
    with open_log(path) as db:
        return list(db.execute("SELECT ts_sec, ts_usec, type, json FROM data ORDER BY rowid"))


def active_log(srv):
    code, raw = srv.req("/logging/active.json")
    assert code == 200
    entry, = strict(raw)
    return entry["kismet.logfile.uuid"], Path(entry["kismet.logfile.path"])


def check_index(path, expected):
    with open_log(path) as db:
        columns = [r[2] for r in db.execute("PRAGMA index_info(data_ts)")]
        assert columns == (["ts_sec", "ts_usec"] if expected else []), columns
        if expected:
            delete = "DELETE FROM data WHERE ts_sec < ?"
            replay = ("SELECT ts_sec, ts_usec, lat, lon, alt, speed, heading, type, json "
                      "FROM data ORDER BY ts_sec, ts_usec")
            for sql, params in ((delete, (1,)), (replay, ())):
                plan = " ".join(r[3] for r in db.execute("EXPLAIN QUERY PLAN " + sql, params))
                assert "data_ts" in plan and "TEMP B-TREE" not in plan, plan


def check_retention(root):
    # Start with a real, unindexed log. Interleave times and tie two rows to
    # check subsecond order and the insertion order within a timestamp.
    with logging_server(root / "default"):
        pass
    source, = (root / "default").glob("*.kismet")
    check_index(source, False)
    now = int(time.time())
    rows = [(now, 900, "test", '{"n":1}'), (now - 7200, 0, "test", '{"n":2}'),
            (now, 100, "test", '{"n":3}'), (now, 100, "test", '{"n":4}')]
    with closing(sqlite3.connect(source)) as db:
        db.executemany("INSERT INTO data (ts_sec, ts_usec, type, json) VALUES (?, ?, ?, ?)", rows)
        db.commit()

    work = root / "rolling"
    with logging_server(work, ["logging.kismetdb.packet_timeout=3600"], source) as srv:
        uid, path = active_log(srv)
        check_index(path, True)

        ordered = sorted(rows, key=lambda r: r[:2])
        wait_for(lambda: read_rows(path) == ordered)
        wait_for(lambda: read_rows(path) == ordered[1:])

        code, _ = srv.req("/logging/by-uuid/" + uid + "/rotate.cmd", {})
        assert code == 200

        def rotated():
            next_uid, next_path = active_log(srv)
            if next_uid != uid and next_path != path:
                return next_path

        check_index(wait_for(rotated), True)
    return path, ordered[1:]


def main():
    os.environ["KISMET_LOCK_ORDER_ABORT"] = "1"
    with tempfile.TemporaryDirectory(prefix="kismet-retention-") as temp:
        root = Path(temp)
        source, kept = check_retention(root)
        with logging_server(root / "replay", ["logging.kismetdb.data_time_index=true"], source):
            path, = (root / "replay").glob("*.kismet")
            check_index(path, True)

            wait_for(lambda: read_rows(path) == kept)

        with logging_server(root / "disabled", ["logging.kismetdb.packet_timeout=3600",
                                                "logging.kismetdb.data_time_index=false"]):
            path, = (root / "disabled").glob("*.kismet")
            check_index(path, False)
    print("data expiry, rotation, replay and index options passed")


if __name__ == "__main__":
    main()
