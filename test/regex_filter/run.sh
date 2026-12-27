#!/bin/bash
# Sends regex filters to every REST route that takes one and checks the limits: an ordinary
# pattern matches as before; an overlong, invalid, too deeply nested or malformed filter and a
# filter with too many pairs each get a 400 with a short fixed text/plain line that doesn't
# repeat the pattern; an entry whose pattern hits a match limit is left out of a 200; the server
# stays up and answers the next request; and a heap-heavy pattern doesn't grow the server by more than 64 MiB.  Also
# sends the deeply nested pattern to the device rules filter.
#
# Usage: test/regex_filter/run.sh [kismet build dir]
# EQUIV_OUT=file writes the device keys and SSIDs each ordinary pattern selects on each route,
# for comparing two builds, and EQUIV_ONLY=1 skips the limit checks (which crash master
# builds) so a base build can write it.  STACK_KIB=128 runs the server with that thread stack size (glibc
# sizes thread stacks from RLIMIT_STACK; 128 KiB is musl's default).  PCRE1=1 also requires the
# per-character recursion pattern to hit the PCRE1 recursion limit.
# Needs python3, curl and ss; uses port $REGEX_TEST_PORT (2743 by default) on 127.0.0.1.

HERE=$(cd "$(dirname "$0")" && pwd)
K=$(cd "${1:-$HERE/../..}" && pwd) || exit 1
PORT=${REGEX_TEST_PORT:-2743}
URL=http://127.0.0.1:$PORT

for b in kismet kismet_cap_pcapfile; do
    [ -x "$K/$b" ] || { echo "FAIL $K/$b not built"; exit 1; }
done

if ss -ltn 2>/dev/null | grep -q "[:.]$PORT " || curl -s -o /dev/null -m 2 "$URL/"; then
    echo "FAIL: port $PORT is already in use; set REGEX_TEST_PORT to a free port"
    exit 1
fi

WORK=$(mktemp -d "${TMPDIR:-/tmp}/regex-test.XXXXXX") || { echo "FAIL: mktemp"; exit 1; }
if [ -n "$KEEP" ]; then echo "work dir: $WORK"; else trap 'rm -rf "$WORK"' EXIT; fi

# Beacons from locally administered BSSIDs with generic SSIDs, and one SSID that a
# backtracking pattern can't match quickly
python3 -I - "$WORK/beacons.pcap" <<'EOF' || { echo "FAIL: no pcap"; exit 1; }
import struct, sys
ssids = [b"param", b"Wi-Fi 1", b"guest-net", b"AA", b"open wifi", b"dev-07", b"Wi-Fi 22",
         b"cafe", b"PARAM-5G", b"x.y", b"dev-33", b"a" * 31 + b"!"]
with open(sys.argv[1], "wb") as f:
    f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 105))
    for n, ssid in enumerate(ssids):
        mac = bytes([0x02, 0, 0, 0, 0x4e, n + 1])
        frame = (b"\x80\x00\x00\x00" + b"\xff" * 6 + mac + mac + b"\x00\x00" + b"\x00" * 8 +
                 b"\x64\x00\x01\x04" + bytes([0, len(ssid)]) + ssid + b"\x01\x04\x82\x84\x8b\x96" +
                 b"\x03\x01\x06")
        for i in range(2):
            f.write(struct.pack("<IIII", 1700000000 + i, 0, len(frame), len(frame)) + frame)
EOF

mkdir -p "$WORK/home"
printf "httpd.bind_address=127.0.0.1\nhttpd.port=%s\nkismet.remote_capture.enabled=false\nkismet.helpers.path=%s\n" \
    "$PORT" "$K" > "$WORK/override.conf"
printf "logging.enabled=false\n" >> "$WORK/override.conf"

(cd "$K" && { [ -z "$STACK_KIB" ] || ulimit -s "$STACK_KIB"; } && KISMET_LOCK_ORDER_ABORT=1 exec ./kismet \
    -f "$K/conf/kismet.conf" --homedir "$WORK/home" --confdir "$K/conf" --datadir "$K" --no-ncurses \
    --override "$WORK/override.conf" -c "$WORK/beacons.pcap:type=pcapfile,realtime=false" \
    > "$WORK/kismet.log" 2>&1 < /dev/null) &
pid=$!

stop() {
    [ -n "$pid" ] || return
    kill $pid 2>/dev/null
    for i in $(seq 1 60); do kill -0 $pid 2>/dev/null || break; sleep 0.5; done
    kill -0 $pid 2>/dev/null && { kill -KILL $pid; echo "FAIL: Kismet did not stop"; fail=1; }
    wait $pid 2>/dev/null
    pid=
}

up=0
for i in $(seq 1 60); do
    kill -0 $pid 2>/dev/null || break
    curl -s -o /dev/null "$URL/session/check_setup_ok" && { up=1; break; }
    sleep 0.5
done
if [ $up = 0 ]; then
    echo "FAIL: Kismet did not start:"; tail -5 "$WORK/kismet.log"; stop; exit 1
fi

fail=0
curl -s -o /dev/null -X POST --data-urlencode username=regextest --data-urlencode password=regextest \
    "$URL/session/set_password"

# The requests and checks; the server's PID is passed so each check can see it's still up
python3 -I - "$URL" "$pid" "${EQUIV_OUT:-}" "${PCRE1:-}" "${EQUIV_ONLY:-}" <<'EOF'
import base64, json, os, subprocess, sys, time, urllib.error, urllib.parse, urllib.request

url, pid, equiv_out, pcre1 = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4] == "1"
equiv_only = sys.argv[5] == "1"
auth = "Basic " + base64.b64encode(b"regextest:regextest").decode()
fails = 0

def alive():
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False

def post(path, body, timeout=30):
    data = urllib.parse.urlencode({"json": json.dumps(body)}).encode()
    req = urllib.request.Request(url + path, data=data, headers={"Authorization": auth})
    t0 = time.monotonic()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.headers.get("Content-Type", ""), r.read(), time.monotonic() - t0
    except urllib.error.HTTPError as e:
        return e.code, e.headers.get("Content-Type", ""), e.read(), time.monotonic() - t0
    except Exception as e:
        return 0, "", repr(e).encode(), time.monotonic() - t0

def get(path, timeout=30):
    req = urllib.request.Request(url + path, headers={"Authorization": auth})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()
    except Exception as e:
        return 0, repr(e).encode()

def strict_json(raw):
    return json.loads(raw.decode("utf-8", "strict"),
                      parse_constant=lambda c: (_ for _ in ()).throw(ValueError(c)))

def vm_hwm_kib():
    try:
        with open("/proc/%d/status" % pid) as f:
            for line in f:
                if line.startswith("VmHWM:"):
                    return int(line.split()[1])
        return 0
    except FileNotFoundError:
        # No /proc (macOS): current RSS, which can miss a peak that has already shrunk
        out = subprocess.run(["ps", "-o", "rss=", "-p", str(pid)], capture_output=True, text=True)
        return int(out.stdout.strip() or 0)

def bad(label, why):
    global fails
    print("FAIL %s: %s" % (label, why))
    fails += 1

# Wait for every device and SSID group
for i in range(60):
    st, ct, raw, _ = post("/devices/last-time/0/devices.json", {})
    st2, _, raw2, _ = post("/phy/phy80211/ssids/views/ssids.json", {})
    if st == 200 and st2 == 200 and len(strict_json(raw)) >= 12 and len(strict_json(raw2)) >= 12:
        break
    time.sleep(0.5)
else:
    print("FAIL: the devices didn't appear")
    sys.exit(1)

devs = strict_json(raw)
key = next(d["kismet.device.base.key"] for d in devs if d["kismet.device.base.macaddr"] == "02:00:00:00:4E:01")

st, _, raw, _ = post("/devices/by-key/%s/set_name.cmd" % key, {"username": "a" * 20000 + "!"})
if st != 200:
    print("FAIL: set_name answered %d" % st)
    sys.exit(1)

NAME = "kismet.device.base.username"
MAC = "kismet.device.base.macaddr"
SSID = "dot11.ssidgroup.ssid"

# Route, the field holding the long subject, the field for an exact match, the value that
# selects one entry, and how to read an entry's identity
routes = [
    ("/devices/last-time/0/devices.json", NAME, MAC, "02:00:00:00:4E:01", "kismet.device.base.key"),
    ("/devices/modified-since/0/devices.json", NAME, MAC, "02:00:00:00:4E:01", "kismet.device.base.key"),
    ("/devices/views/all/last-time/0/devices.json", NAME, MAC, "02:00:00:00:4E:01", "kismet.device.base.key"),
    ("/devices/views/all/modified-since/0/devices.json", NAME, MAC, "02:00:00:00:4E:01", "kismet.device.base.key"),
    ("/devices/views/all/devices.json", NAME, MAC, "02:00:00:00:4E:01", "kismet.device.base.key"),
    ("/phy/phy80211/ssids/views/ssids.json", SSID, SSID, "param", SSID),
]

def entries(raw):
    v = strict_json(raw)
    if isinstance(v, dict) and "data" in v:
        v = v["data"]
    return v

def expect_400(label, path, body, text, limit_s=5.0):
    st, ct, raw, dt = post(path, body)
    if st != 400:
        bad(label, "wanted 400, got %d: %r" % (st, raw[:100]))
    elif not ct.startswith("text/plain"):
        bad(label, "sent as %r" % ct)
    elif len(raw) > 128 or raw.count(b"\n") != 1:
        bad(label, "not one short line: %r" % raw[:100])
    elif text.encode() not in raw:
        bad(label, "wanted %r, got %r" % (text, raw))
    elif dt > limit_s:
        bad(label, "took %.1f s" % dt)
    else:
        print("ok   %s (400 in %.2f s)" % (label, dt))
    if not alive():
        bad(label, "the server died")
        sys.exit(1)
    st, _, _, _ = post("/system/status.json", {})
    if st != 200:
        bad(label, "the next request answered %d" % st)

def expect_entries(label, path, body, want):
    st, ct, raw, _ = post(path, body)
    if st != 200:
        bad(label, "wanted 200, got %d: %r" % (st, raw[:100]))
        return None
    try:
        e = entries(raw)
    except ValueError as x:
        bad(label, "invalid JSON: %s" % x)
        return None
    if want is not None and len(e) != want:
        bad(label, "wanted %d entries, got %d" % (want, len(e)))
    else:
        print("ok   %s (200, %d entries)" % (label, len(e)))
    return e

CRAFTED_SSID = "a" * 31 + "!"

def expect_without(label, path, body, ident, gone, want, limit_s):
    t0 = time.monotonic()
    e = expect_entries(label, path, body, want)
    dt = time.monotonic() - t0
    if e is not None and gone in [str(x.get(ident)) for x in e]:
        bad(label, "the entry that hit a limit is in the result")
    if dt > limit_s:
        bad(label, "took %.1f s" % dt)
    if not alive():
        bad(label, "the server died")
        sys.exit(1)

nested = "(" * 200 + "a" + ")" * 200
heap = "(a" + "()" * 1000 + ")*$"
long_pattern = "a" * 4097

for path, long_field, exact_field, exact, ident in ([] if equiv_only else routes):
    r = path.split(".json")[0]
    total = len(entries(post(path, {})[2]))

    # A GET has no body, so no JSON at all
    st, raw = get(path)
    if st != 200:
        bad("%s GET" % r, "wanted 200, got %d: %r" % (st, raw[:100]))
    elif len(entries(raw)) != total:
        bad("%s GET" % r, "wanted %d entries, got %d" % (total, len(entries(raw))))
    else:
        print("ok   %s GET (200, %d entries)" % (r, total))

    expect_entries("%s ordinary" % r, path, {"regex": [[exact_field, "^%s$" % exact]]}, 1)
    expect_entries("%s null" % r, path, {"regex": None}, total)
    expect_entries("%s empty list" % r, path, {"regex": []}, 0)
    expect_entries("%s 4096 bytes" % r, path, {"regex": [[exact_field, "a" * 4096]]}, 0)
    expect_entries("%s 32 pairs" % r, path, {"regex": [[exact_field, "^%s$" % exact]] * 32}, 1)
    expect_entries("%s nested 32" % r, path, {"regex": [[exact_field, "(" * 32 + exact + ")" * 32]]}, 1)

    expect_400("%s 4097 bytes" % r, path, {"regex": [[exact_field, long_pattern]]}, "longer than 4096")
    expect_400("%s invalid" % r, path, {"regex": [[exact_field, "("]]}, "not a valid pattern")
    expect_400("%s NUL" % r, path, {"regex": [[exact_field, "a\u0000b"]]}, "not a valid pattern")
    expect_400("%s a string" % r, path, {"regex": "x"}, "list of [field, regex] pairs")
    expect_400("%s one element" % r, path, {"regex": [["f"]]}, "list of [field, regex] pairs")
    expect_400("%s number field" % r, path, {"regex": [[1, "a"]]}, "list of [field, regex] pairs")
    expect_400("%s 33 pairs" % r, path, {"regex": [[exact_field, "a"]] * 33}, "too many regex pairs")
    expect_400("%s 1025-byte field" % r, path, {"regex": [["f" * 1025, "a"]]}, "longer than 1024")
    expect_400("%s nested 33" % r, path, {"regex": [[exact_field, "(" * 33 + "a" + ")" * 33]]}, "more than 32 deep")
    expect_400("%s nested 200" % r, path, {"regex": [[exact_field, nested]]}, "more than 32 deep")
    # A limit hit leaves that entry out; the rest still match
    gone = key if long_field == NAME else CRAFTED_SSID
    others = [MAC, "^02:00:00:00:4E:0[2-5]$", 4] if long_field == NAME else [SSID, "^dev-", 2]
    expect_without("%s backtracking" % r, path, {"regex": [[long_field, "(a|aa)+$"], others[:2]]},
                   ident, gone, others[2], 2.0)

    if long_field == NAME:
        hwm = vm_hwm_kib()
        # Eight pairs keep the request inside the 100 KB body limit
        expect_without("%s heap pattern" % r, path, {"regex": [[long_field, heap]] * 8}, ident, gone, 0, 5.0)
        grew = vm_hwm_kib() - hwm
        if grew > 64 * 1024:
            bad("%s heap pattern" % r, "peak memory grew by %d KiB" % grew)
        else:
            print("ok   %s heap pattern: peak memory +%d KiB" % (r, grew))

        # Recursion per character, as the musl crash did: PCRE1 hits its recursion limit and
        # leaves the device out.  The anchored one can't be ruled out by a required-character
        # check, and PCRE2 may match it.
        for rec in ("(a|b)*c", "^(a|b)*$"):
            st, _, raw, dt = post(path, {"regex": [[long_field, rec]]})
            if not alive():
                bad("%s recursion %s" % (r, rec), "the server died")
                sys.exit(1)
            keys = [str(e.get(ident)) for e in entries(raw)] if st == 200 else []
            if st != 200 or ((pcre1 or rec == "(a|b)*c") and keys):
                bad("%s recursion %s" % (r, rec), "answered %d with %d entries: %r" % (st, len(keys), raw[:80]))
            else:
                print("ok   %s recursion %s (200, %d entries, %.2f s)" % (r, rec, len(keys), dt))

# The device rules filter compiles its regexes with the same nesting limit
if not equiv_only:
    st, raw = get("/devices/views/phydot11_accesspoints/devices.json")
    if st != 200 or not isinstance(entries(raw), list):
        bad("access point view GET", "answered %d: %r" % (st, raw[:100]))
    else:
        print("ok   access point view GET (200, %d entries)" % len(entries(raw)))

    st, ct, raw, _ = post("/devices/views/all/devices.json", {"filter": 'kismet.device.base.name matches "%s"' % nested})
    if not alive():
        bad("device rules nested 200", "the server died")
        sys.exit(1)
    if st != 400:
        bad("device rules nested 200", "wanted 400, got %d: %r" % (st, raw[:100]))
    else:
        print("ok   device rules nested 200 (400)")

# Equivalence: what each ordinary pattern selects
if equiv_out:
    patterns = [".*", "^Wi-Fi", "(?i)PARAM", "^02:00:00:00:4E:0[1-5]$", "[0-9]{2}$", "guest|open",
                "nomatch-xyz", "^a+!$", "\\.", "^(dev|cafe)"]
    fields = {NAME: [NAME, "kismet.device.base.commonname", MAC], SSID: [SSID]}
    with open(equiv_out, "w") as out:
        for path, long_field, exact_field, exact, ident in routes:
            st, raw = get(path)
            keys = sorted(str(e.get(ident)) for e in entries(raw)) if st == 200 else ["status %d" % st]
            out.write("%s GET %s\n" % (path, ",".join(keys)))
            for p in patterns:
                for f in fields[long_field]:
                    for body in ({"regex": [[f, p]]}, {"regex": [[f, p], ["no.such.field", p]]}):
                        st, _, raw, _ = post(path, body)
                        keys = sorted(str(e.get(ident)) for e in entries(raw)) if st == 200 else ["status %d" % st]
                        out.write("%s %s %s %d %s\n" % (path, f, p, len(body["regex"]), ",".join(keys)))
    print("ok   equivalence data in %s" % equiv_out)

sys.exit(1 if fails else 0)
EOF
[ $? = 0 ] || fail=1

stop

if grep -v "Remote side closed read pipe" "$WORK/kismet.log" | grep -E "FATAL|lock order|Uncaught"; then
    echo "FAIL: errors in the server output"; fail=1
fi

# Skipped entries get one fixed-text line per kind
if [ -z "$EQUIV_ONLY" ]; then
    for kind in "devices" "SSID groups"; do
        if grep -qE "regex filter: [0-9]+ $kind skipped, too expensive to match" "$WORK/kismet.log"; then
            echo "ok   skip line for $kind"
        else
            echo "FAIL: no skip line for $kind"; fail=1
        fi
    done
fi

[ $fail = 0 ] && echo "PASS" || echo "FAILED"
exit $fail
