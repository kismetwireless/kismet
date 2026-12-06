#!/bin/bash
# Replay data frames with and without the +HTC (Order) bit through a Kismet build: the HT Control
# field of QoS frames must not shift the LLC header, so WPA handshakes and DHCP hostnames are
# seen for 3 and 4 address frames with and without it, and a non-QoS frame with Order keeps its
# 24 byte header.  hidedata and the data content filter must cut each logged frame (pcapng) to
# its whole header, HT Control included, and keep EAPOL-Key frames whole.  Then every frame cut
# at every length, with and without hidedata, which must not stop Kismet.  Every JSON reply is
# parsed as strict UTF-8.
#
# Usage: test/dot11_data_htc/run.sh [kismet build dir]
# Needs python3; uses port $HTC_DATA_TEST_PORT (2677 by default) on 127.0.0.1, and no remote
# capture port; pcapng logs go to the work dir.  Set KEEP=1 to keep the work dir.

HERE=$(cd "$(dirname "$0")" && pwd)
K=$(cd "${1:-$HERE/../..}" && pwd) || exit 1
PORT=${HTC_DATA_TEST_PORT:-2677}
WORK=$(mktemp -d "${TMPDIR:-/tmp}/data-htc-test.XXXXXX") || { echo "mktemp failed"; exit 1; }
if [ -n "$KEEP" ]; then echo "work dir: $WORK"; else trap 'rm -rf "$WORK"' EXIT; fi

# GET a path; "packets" prints the frames read, "summary" what the test compares as JSON
api() {
    python3 -I - "$PORT" "$1" "$2" <<'EOF'
import base64, json, sys, urllib.request
port, path, what = sys.argv[1:4]
def get(p):
    req = urllib.request.Request("http://127.0.0.1:%s%s" % (port, p))
    req.add_header("Authorization", "Basic " + base64.b64encode(b"htctest:htctest").decode())
    raw = urllib.request.urlopen(req, timeout=5).read()
    return json.loads(raw.decode("utf-8", "strict"), parse_constant=lambda c: (_ for _ in ()).throw(ValueError(c)))
def values(m):
    if isinstance(m, dict):
        return list(m.values())
    return m if isinstance(m, list) else []
try:
    data = get(path)
    if what == "packets":
        print(sum(s.get("kismet.datasource.num_packets", 0) for s in data))
        sys.exit(0)
    devs = {d["kismet.device.base.macaddr"].upper(): d for d in data}
    out = {"devices": len(devs)}
    ap = devs.get("02:00:00:48:54:01", {}).get("dot11.device", {})
    hs = ap.get("dot11.device.wpa_handshake_list", {})
    out["handshakes"] = {m.upper(): sorted(k.get("dot11.eapol.message_num") for k in values(v))
                         for m, v in (hs.items() if isinstance(hs, dict) else [])
                         if m.upper() != "02:00:00:48:54:01"}
    hosts = {}
    for m, d in devs.items():
        for c in values(d.get("dot11.device", {}).get("dot11.device.client_map")):
            if c.get("dot11.client.dhcp_host"):
                hosts.setdefault(m, []).append(c["dot11.client.dhcp_host"])
    out["hosts"] = {m: sorted(h) for m, h in hosts.items()}
    print(json.dumps(out, sort_keys=True))
except Exception:
    sys.exit(1)
EOF
}

# replay <run> <capture> [override lines]: leaves the summary in $WORK/<run>/summary.json and
# a pcapng log in $WORK/<run>/
replay() {
    local run=$1 cap=$2 extra=$3 frames pid i n done_=0
    mkdir -p "$WORK/$run/home"

    if python3 -I -c 'import socket, sys; socket.create_connection(("127.0.0.1", int(sys.argv[1])), 1)' "$PORT" 2> /dev/null; then
        echo "port $PORT is already in use; set HTC_DATA_TEST_PORT"; exit 1
    fi

    frames=$(python3 -I "$HERE/htc_pcaps.py" "$cap" "$WORK/$run") || { echo "FAIL $run: no pcap"; return 1; }

    # The first copy of a key wins, so the run's own lines go first
    : > "$WORK/$run/override.conf"
    [ -n "$extra" ] && printf "%s\n" "$extra" >> "$WORK/$run/override.conf"
    printf "httpd.bind_address=127.0.0.1\nhttpd.port=%s\nkismet.remote_capture.enabled=false\nlogging.enabled=true\nlogging.types=pcapng\nlogging.prefix=%s/\nlogging.title=htc\nhttpd.username=htctest\nhttpd.password=htctest\nkismet.helpers.path=%s\n" \
        "$PORT" "$WORK/$run" "$K" >> "$WORK/$run/override.conf"

    (cd "$K" && exec ./kismet -f "$K/conf/kismet.conf" --homedir "$WORK/$run/home" --confdir "$K/conf" \
        --datadir "$K" --no-ncurses --override "$WORK/$run/override.conf" \
        -c "$WORK/$run/$cap.pcap:type=pcapfile,realtime=false" > "$WORK/$run/kismet.log" 2>&1 < /dev/null) &
    pid=$!

    for i in $(seq 1 60); do
        kill -0 $pid 2> /dev/null || break
        n=$(api /datasource/all_sources.json packets)
        [ -n "$n" ] && [ "$n" -ge "$frames" ] && { done_=1; break; }
        sleep 1
    done
    if [ $done_ = 0 ]; then
        echo "FAIL $run: Kismet did not replay the pcap:"; tail -5 "$WORK/$run/kismet.log"
        kill $pid 2> /dev/null; wait $pid 2> /dev/null; return 1
    fi
    sleep 2

    api /devices/views/all/devices.json summary > "$WORK/$run/summary.json"
    local rc=$?
    kill -0 $pid 2> /dev/null || { echo "FAIL $run: Kismet exited"; rc=1; }
    # SIGTERM shuts down cleanly, which flushes the pcapng log
    kill $pid 2> /dev/null; wait $pid 2> /dev/null
    # the pcapfile helper reports the server going away as FATAL; anything else fails
    if grep -v "FATAL: Remote side closed read pipe" "$WORK/$run/kismet.log" | grep -q "Uncaught exception\|FATAL"; then
        echo "FAIL $run: $(grep -v "FATAL: Remote side closed read pipe" "$WORK/$run/kismet.log" | \
            grep -m1 "Uncaught exception\|FATAL")"; rc=1
    fi
    [ $rc = 0 ] || { echo "FAIL $run: no summary"; return 1; }
    echo "     $run: $(cat "$WORK/$run/summary.json")"
}

fail=0
replay normal frames "" || fail=1
replay hidedata frames "dot11.hide_data=true" || fail=1
replay filter frames "dot11.content_filter.default=block" || fail=1
replay sweep sweep "" || fail=1
replay sweep_hidedata sweep "dot11.hide_data=true" || fail=1

python3 -I - "$WORK" <<'EOF' || fail=1
import glob, json, struct, sys
w = sys.argv[1]
bad = 0
def check(what, ok, detail=""):
    global bad
    print("%s %s%s" % ("ok  " if ok else "FAIL", what, "" if ok else ": " + str(detail)))
    bad |= not ok

# 802.11 data frames of a pcapng log: sequence number -> captured lengths
def logged(run):
    paths = glob.glob(w + "/" + run + "/*.pcapng")
    if len(paths) != 1:
        raise ValueError("%d pcapng logs" % len(paths))
    buf = open(paths[0], "rb").read()
    pos, links, out = 0, [], {}
    while pos + 12 <= len(buf):
        btype, blen = struct.unpack_from("<II", buf, pos)
        if blen < 12 or blen % 4 or pos + blen > len(buf):
            raise ValueError("bad block at %d" % pos)
        if btype == 1:
            links.append(struct.unpack_from("<H", buf, pos + 8)[0])
        elif btype == 6:
            ifid, _, _, caplen, _ = struct.unpack_from("<IIIII", buf, pos + 8)
            p = buf[pos + 28:pos + 28 + caplen]
            if links[ifid] == 105 and caplen >= 24 and (p[0] >> 2) & 0x03 == 2:
                out.setdefault(struct.unpack_from("<H", p, 22)[0] >> 4, []).append(caplen)
        pos += blen
    return out

try:
    expect = {int(k): v for k, v in json.load(open(w + "/normal/expect.json")).items()}
    s = {r: json.load(open("%s/%s/summary.json" % (w, r))) for r in
         ("normal", "hidedata", "filter", "sweep", "sweep_hidedata")}
except Exception as e:
    print("FAIL summaries: %s" % e); sys.exit(1)

full = [1, 2, 3, 4]
hosts = {"06:00:00:48:54:03": ["kt-htc-qos-order"], "06:00:00:48:54:04": ["kt-htc-qos"],
         "06:00:00:48:54:05": ["kt-htc-legacy-order"], "06:00:00:48:54:06": ["kt-htc-wds-order"],
         "06:00:00:48:54:07": ["kt-htc-wds"]}
for run in ("normal", "hidedata", "filter"):
    hs = s[run]["handshakes"]
    check(run + " handshake, QoS data with HT Control", hs.get("06:00:00:48:54:01") == full, hs)
    check(run + " handshake, QoS data", hs.get("06:00:00:48:54:02") == full, hs)
    check(run + " DHCP hostnames", s[run]["hosts"] == ({} if run == "hidedata" else hosts), s[run]["hosts"])
    try:
        log = logged(run)
    except Exception as e:
        check(run + " pcapng log", False, e); continue
    for seq, e in sorted(expect.items()):
        cut = run != "normal" and not e["keep"]
        want = min(e["hdr"], e["len"]) if cut else e["len"]
        check("%s logged frame %d is %d bytes (%s)" % (run, seq, want, "header" if cut else "whole"),
              log.get(seq) == [want], log.get(seq))
for run in ("sweep", "sweep_hidedata"):
    check(run + " produced devices", s[run]["devices"] > 0)
sys.exit(bad)
EOF

[ $fail = 0 ] && echo "PASS" || echo "FAIL"
exit $fail
