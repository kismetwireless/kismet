"""Run python3 -I test/device_periodic/live_test.py after building kismet."""

from contextlib import closing
import os
from pathlib import Path
import socket
import sqlite3
import sys
import tempfile
import time

TREE = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(TREE / "test/device_search"))
sys.path.insert(0, str(TREE / "test/datasource_lifecycle"))
from run import server, strict, wait_up  # noqa: E402
from lcfake import NEWSOURCE, PACKET, Peer, beacon, frame, mp  # noqa: E402


def wait_for(predicate):
    for _ in range(120):
        if predicate():
            return
        time.sleep(0.1)
    raise AssertionError("timed out waiting for " + predicate.__name__)


def check(srv, sock, work):
    uuid = "1f0c7a3e-0000-4000-8000-000000000049"
    peer = Peer(sock.sendall, uuid)
    definition = {1: "lcfake0:name=periodic,uuid=" + uuid, 2: "linuxwifi", 3: uuid}
    sock.sendall(frame(NEWSOURCE, 0, peer.next_seq(), mp(definition)))
    while not peer.opened:
        data = sock.recv(65536)
        if not data:
            raise RuntimeError("test source closed during startup")
        peer.buf += data
        for cmd, seq, body in peer.frames():
            peer.handle(cmd, seq, body)

    def send(n, freq, age=0):
        data = bytearray(beacon(n))
        data[22] = peer.seq % 256
        signal = {1: (-50) & 0xffffffff, 5: freq}
        packet = {1: 105, 2: int(time.time()) - age, 3: 0, 4: len(data), 6: data}
        sock.sendall(frame(PACKET, 0, peer.next_seq(), mp({2: signal, 4: packet})))

    def recent(freq):
        code, raw = srv.req("/channels/channels.json")
        assert code == 200
        for channel in strict(raw)["kismet.channeltracker.frequency_map"].values():
            if channel["kismet.channelrec.frequency"] == freq:
                rrd = channel["kismet.channelrec.device_rrd"]
                samples = rrd["kismet.common.rrd.minute_vec"]
                end = rrd["kismet.common.rrd.last_time"]
                return max(samples[(end - offset) % 60] for offset in range(3))
        return None

    def rows(path):
        with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=2)) as db:
            if not db.execute("SELECT 1 FROM sqlite_master WHERE name='devices'").fetchone():
                return {}
            return {mac: strict(blob) for mac, blob in db.execute("SELECT devmac, device FROM devices")}

    def logs():
        return sorted(Path(work).glob("*.kismet"))

    def both_logged():
        return any(len(rows(path)) == 2 for path in logs())

    def both_active():
        return recent(2437000) == 2

    def one_expired():
        return recent(2437000) == 1

    def moved():
        return recent(2437000) == 0 and recent(2412000) == 1

    send(1, 2437000)
    send(2, 2437000, 24)
    wait_for(both_active)
    wait_for(both_logged)
    wait_for(one_expired)
    send(1, 2412000)
    wait_for(moved)

    # A name change is a modification without a packet. Require it to be
    # visible before shutdown, then check that rotation also wrote the idle row.
    first = "02:00:00:00:00:01"
    key = rows(logs()[-1])[first]["kismet.device.base.key"]
    code, raw = srv.req("/devices/by-key/" + key + "/set_name.cmd", {"username": "periodic"})
    assert code == 200, raw

    def renamed():
        return rows(logs()[-1]).get(first, {}).get("kismet.device.base.username") == "periodic"

    wait_for(renamed)
    current = len(logs())
    code, raw = srv.req("/logging/active.json")
    assert code == 200
    logfile = strict(raw)[0]["kismet.logfile.uuid"]
    code, raw = srv.req("/logging/by-uuid/" + logfile + "/rotate.cmd", {})
    assert code == 200, raw

    def rotated():
        return len(logs()) > current and len(rows(logs()[-1])) == 2 and renamed()

    wait_for(rotated)


def main():
    os.environ["KISMET_LOCK_ORDER_ABORT"] = "1"
    with socket.socket() as http, socket.socket() as remote:
        http.bind(("127.0.0.1", 0))
        remote.bind(("127.0.0.1", 0))
        port, rport = http.getsockname()[1], remote.getsockname()[1]

    with tempfile.TemporaryDirectory(prefix="kismet-periodic-") as work:
        extra = ["kismet.remote_capture.enabled=true", "kismet.remote_capture.listen=127.0.0.1",
                 "kismet.remote_capture.port=%d" % rport, "kismet.remote_capture.override_timestamp=false",
                 "kismet.packets.threads=1", "logging.enabled=true", "logging.types=kismet",
                 "logging.prefix=" + work, "logging.kismetdb.devices_rate=1", "logging.kismetdb.packets=false",
                 "logging.kismetdb.commit_interval=1"]
        srv = server(str(TREE), port, work, [], extra)
        try:
            assert wait_up(srv)
            with socket.create_connection(("127.0.0.1", rport), timeout=10) as sock:
                check(srv, sock, work)
        finally:
            stopped = srv.stop()
            if not stopped or srv.proc.returncode != 0:
                print(Path(srv.log).read_text(errors="replace")[-2500:])
                raise RuntimeError("server exited abnormally")
    print("periodic device logging, rotation and channel counts passed")


if __name__ == "__main__":
    main()
