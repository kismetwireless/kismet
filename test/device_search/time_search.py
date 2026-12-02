#!/usr/bin/env python3
# Time device list searches with and without search_fields on captures from scale_pcaps.py.
# Replays them, waits for the device count to settle, then runs each search REPEAT times and
# prints the median and the 95th percentile in milliseconds, and the matches.
#
# Usage: time_search.py --tree DIR --wifi PCAP --wire PCAP [--port N] [--repeat N] [--out FILE]
# Uses port 2623 (SEARCH_TEST_PORT) on 127.0.0.1; refuses a port that is already listening.
import json, os, shutil, statistics, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from run import server, wait_up, port_free, strict, FIELDS, SEARCH_FIELDS  # noqa: E402

TERMS = ["scale-host-7", "198.18.3", "wired-scale-1", "10.0.1", "no-such-name", "02:c5"]


def count(srv):
    code, raw = srv.req("/devices/views/all/devices.json", {"fields": ["kismet.device.base.key"]},
            {"page": "0", "length": "1"})
    return strict(raw).get("total_row", 0) if code == 200 else -1


def timed(srv, body, form, repeat):
    times, n = [], None
    for i in range(repeat):
        t = time.monotonic()
        code, raw = srv.req("/devices/views/all/devices.json", body, form)
        times.append((time.monotonic() - t) * 1000)
        if code != 200:
            return None, code
        n = strict(raw).get("last_row")
    times.sort()
    return {"median_ms": round(statistics.median(times), 1),
            "p95_ms": round(times[min(len(times) - 1, int(len(times) * 0.95))], 1), "matches": n}, 200


def main():
    a = sys.argv[1:]
    kw = {"--tree": None, "--wifi": None, "--wire": None, "--repeat": "50", "--out": None,
          "--port": os.environ.get("SEARCH_TEST_PORT", "2623")}
    i = 0
    while i < len(a):
        if a[i] not in kw or i + 1 >= len(a):
            sys.exit("usage: time_search.py --tree DIR --wifi PCAP --wire PCAP [--port N] [--repeat N] [--out FILE]")
        kw[a[i]] = a[i + 1]
        i += 2
    if not (kw["--tree"] and kw["--wifi"] and kw["--wire"]):
        sys.exit("--tree, --wifi and --wire are required")
    port, repeat = int(kw["--port"]), int(kw["--repeat"])
    if not port_free(port):
        sys.exit("port %d is already listening; set SEARCH_TEST_PORT" % port)

    work = tempfile.mkdtemp(prefix="kismet-search-time-")
    res = {}
    srv = None
    try:
        srv = server(os.path.abspath(kw["--tree"]), port, os.path.join(work, "srv"),
                [os.path.abspath(kw["--wifi"]) + ":name=wifi,type=pcapfile,realtime=false",
                 os.path.abspath(kw["--wire"]) + ":name=wire,type=pcapfile,realtime=false"])
        if not wait_up(srv):
            sys.exit("Kismet did not start")
        last, still = -1, 0
        while still < 5:
            time.sleep(2)
            n = count(srv)
            still = still + 1 if n == last else 0
            last = n
        res["devices"] = last
        for t in TERMS:
            for label, body in (("plain", {"fields": FIELDS}),
                                ("search_fields", {"fields": FIELDS, "search_fields": SEARCH_FIELDS})):
                r, code = timed(srv, body, {"search": t, "page": "0", "length": "50"}, repeat)
                res["%s %s" % (label, t)] = r if r is not None else "HTTP %d" % code
                r, code = timed(srv, dict(body, filter="text(%s)" % json.dumps(t)), {"page": "0", "length": "50"}, repeat)
                res["%s text(%s)" % (label, t)] = r if r is not None else "HTTP %d" % code
    finally:
        if srv is not None:
            srv.stop()
        shutil.rmtree(work, ignore_errors=True)

    out = json.dumps(res, indent=1)
    print(out)
    if kw["--out"]:
        with open(kw["--out"], "w") as f:
            f.write(out + "\n")


if __name__ == "__main__":
    main()
