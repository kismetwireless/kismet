"""Check exact MAC filters against a full scan, including masked reports and two PHYs.

Build kismet, then run python3 -I test/device_search/filter_mac_test.py.
Uses two ephemeral loopback ports and synthetic reports from the lifecycle test peer.
"""

import json
from pathlib import Path
import socket
import sys
import tempfile
import time

TREE = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(TREE / "test/device_search"))
sys.path.insert(0, str(TREE / "test/datasource_lifecycle"))
from run import server, strict, wait_up  # noqa: E402
from lcfake import NEWSOURCE, PACKET, Peer, frame, mp  # noqa: E402


def check(srv, sock):
    uuid = "1f0c7a3e-0000-4000-8000-000000000035"
    peer = Peer(sock.sendall, uuid)
    definition = {1: "lcfake0:name=reports,uuid=" + uuid, 2: "linuxwifi", 3: uuid}
    sock.sendall(frame(NEWSOURCE, 0, peer.next_seq(), mp(definition)))
    while not peer.opened:
        data = sock.recv(65536)
        if not data:
            raise RuntimeError("server closed before opening the test source")
        peer.buf += data
        for cmd, seq, body in peer.frames():
            peer.handle(cmd, seq, body)

    def query(expr, view="all", form=None, **extra):
        body = {"fields": ["kismet.device.base.macaddr", "kismet.device.base.phyname"],
                "filter": expr, **extra}
        code, raw = srv.req("/devices/views/" + view + "/devices.json", body, form)
        assert code == 200, (expr, code, raw[:200])
        return strict(raw)

    def wait_count(count):
        for _ in range(100):
            if len(query("mac == 02:00")) == count:
                return
            time.sleep(0.05)
        raise RuntimeError("expected %d devices" % count)

    # Insert the larger address first. Comparing only the masked prefix when
    # inserting the second would put it on the wrong side of the first.
    for addr in ("02:00:00:00:00:02", "02:00:00:00:00:01/FF"):
        report = {1: "BLUETOOTHSCAN", 2: int(time.time()), 3: 0, 4: json.dumps({"btaddr": addr})}
        sock.sendall(frame(PACKET, 0, peer.next_seq(), mp({5: report})))
    wait_count(2)
    exact = "mac == 02:00:00:00:00:01"
    # /48 forces a scan and matches the same six-byte addresses in this input.
    assert query(exact) == query(exact + "/48") and len(query(exact)) == 1

    # The Wi-Fi beacon shares its MAC with the second Bluetooth report.
    sock.sendall(peer.packet(1))
    wait_count(3)
    expected = query(exact + "/48")
    assert len(expected) == 2 and query(exact) == expected
    assert query(exact + " and packets > 10") == []
    assert query(exact, filter_sort="phy desc") == query(exact + "/48", filter_sort="phy desc")
    assert query(exact, view="phy-IEEE802.11") == [expected[1]]
    for page in (0, 1):
        result = query(exact, form={"page": str(page), "length": "1"})
        assert result["total_row"] == 3 and result["last_row"] == 2
        assert result["data"] == [expected[page]]
    result = query(exact, form={"start": "0", "length": "10", "draw": "7"}, datatable=True)
    assert result["recordsTotal"] == 3 and result["recordsFiltered"] == 2
    assert result["data"] == expected


def main():
    with socket.socket() as http, socket.socket() as remote:
        http.bind(("127.0.0.1", 0))
        remote.bind(("127.0.0.1", 0))
        port, rport = http.getsockname()[1], remote.getsockname()[1]

    with tempfile.TemporaryDirectory(prefix="kismet-filter-") as work:
        srv = server(str(TREE), port, work, [], ["kismet.remote_capture.enabled=true",
                      "kismet.remote_capture.listen=127.0.0.1", "kismet.remote_capture.port=%d" % rport,
                      "kismet.packets.threads=1"])
        try:
            if not wait_up(srv):
                raise RuntimeError("server did not start")
            with socket.create_connection(("127.0.0.1", rport), timeout=10) as sock:
                check(srv, sock)
        finally:
            stopped = srv.stop()
            assert stopped and srv.proc.returncode == 0
    print("device MAC filters passed")


if __name__ == "__main__":
    main()
