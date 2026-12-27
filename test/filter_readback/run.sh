#!/bin/bash
# Sets and removes MACs in the class and packet filters (kismetdb_devices, kismetdb_packets,
# dot11_content) and reads each filter back after every change, as json, prettyjson, ekjson,
# itjson and tjson; checks that a list with one bad entry changes nothing; then does the same
# from several clients at once while the packet filter defaults toggle and a pcapfile source
# replays data frames through the filters (check.py).  Fails if a read-back doesn't
# strict-parse to the entries set, if Kismet stops or logs a fatal error, or, on a TSan
# build, if ThreadSanitizer reports anything in the class or packet filter code.
#
# Usage: test/filter_readback/run.sh [kismet build dir]
# Needs python3, curl and ss, and kismet_cap_pcapfile built; uses port
# $FILTER_READBACK_TEST_PORT (2745 by default) on 127.0.0.1, and no remote capture port.  A
# kismetdb log in the work dir registers the kismetdb filter routes.  KEEP=1 keeps the work
# dir, with the TSan logs (tsan.*) of a TSan build.

HERE=$(cd "$(dirname "$0")" && pwd)
K=$(cd "${1:-$HERE/../..}" && pwd) || exit 1
PORT=${FILTER_READBACK_TEST_PORT:-2745}
URL=http://127.0.0.1:$PORT

for b in kismet kismet_cap_pcapfile; do
    [ -x "$K/$b" ] || { echo "FAIL $K/$b not built"; exit 1; }
done

if ss -ltn 2>/dev/null | grep -q "[:.]$PORT " || curl -s -o /dev/null -m 2 "$URL/"; then
    echo "FAIL: port $PORT is already in use; set FILTER_READBACK_TEST_PORT to a free port"
    exit 1
fi

WORK=$(mktemp -d "${TMPDIR:-/tmp}/filter-readback.XXXXXX") || { echo "FAIL: mktemp"; exit 1; }
if [ -n "$KEEP" ]; then echo "work dir: $WORK"; else trap 'rm -rf "$WORK"' EXIT; fi

# 10 s of 802.11 data frames at 1 ms, between locally administered MACs; the sequence number
# and payload change every frame, so no frame is a duplicate the loggers would skip
python3 -I - "$WORK/flow.pcap" <<'EOF' || { echo "FAIL: no pcap"; exit 1; }
import struct, sys
bssid = bytes([0x02, 0, 0, 0x5a, 0, 1])
dst = bytes([0x02, 0, 0, 0x5a, 2, 1])
with open(sys.argv[1], "wb") as f:
    f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 105))
    for i in range(10000):
        sta = bytes([0x02, 0, 0, 0x5a, 1, i % 16])
        payload = struct.pack("<I", i) + bytes((i + k) & 0xff for k in range(28))
        # Data, to-DS: addr1 BSSID, addr2 source, addr3 destination; LLC/SNAP, local ethertype
        frame = (b"\x08\x01\x00\x00" + bssid + sta + dst + struct.pack("<H", (i % 4096) << 4) +
                 b"\xaa\xaa\x03\x00\x00\x00\x88\xb5" + payload)
        f.write(struct.pack("<IIII", 1700000000 + i // 1000, (i % 1000) * 1000, len(frame), len(frame)) + frame)
EOF

mkdir -p "$WORK/home" "$WORK/logs"
printf "httpd.bind_address=127.0.0.1\nhttpd.port=%s\nkismet.remote_capture.enabled=false\nkismet.helpers.path=%s\n" \
    "$PORT" "$K" > "$WORK/override.conf"
printf "logging.enabled=true\nlogging.types=kismet\nlogging.prefix=%s\nlogging.title=filtertest\n" \
    "$WORK/logs" >> "$WORK/override.conf"

# Ignored by builds without TSan
export TSAN_OPTIONS="${TSAN_OPTIONS:+$TSAN_OPTIONS:}halt_on_error=0:log_path=$WORK/tsan"

(cd "$K" && KISMET_LOCK_ORDER_ABORT=1 exec ./kismet -f "$K/conf/kismet.conf" --homedir "$WORK/home" \
    --confdir "$K/conf" --datadir "$K" --no-ncurses --override "$WORK/override.conf" \
    > "$WORK/kismet.log" 2>&1 < /dev/null) &
pid=$!

# A sanitizer build starts slowly
up=0
for i in $(seq 1 120); do
    kill -0 $pid 2>/dev/null || break
    curl -s -o /dev/null "$URL/session/check_setup_ok" && { up=1; break; }
    sleep 0.5
done
if [ $up = 0 ]; then
    echo "FAIL: Kismet did not start:"; tail -5 "$WORK/kismet.log"; kill $pid 2>/dev/null; wait $pid; exit 1
fi

fail=0
python3 -I "$HERE/check.py" "$URL" filtertest filtertest "$WORK/flow.pcap" || fail=1

if kill -0 $pid 2>/dev/null; then
    kill $pid
    for i in $(seq 1 60); do kill -0 $pid 2>/dev/null || break; sleep 0.5; done
    kill -0 $pid 2>/dev/null && { kill -KILL $pid; echo "FAIL: Kismet did not stop"; fail=1; }
    wait $pid 2>/dev/null
else
    wait $pid
    echo "FAIL: Kismet exited during the test (status $?)"
    fail=1
fi

# The pcapfile helper's pipe closing at shutdown is logged as FATAL
if grep -v "Remote side closed read pipe" "$WORK/kismet.log" | \
        grep -E -m 5 'FATAL|AddressSanitizer|runtime error:|Segmentation|SIGSEGV'; then
    echo "FAIL: fatal error in the Kismet log ($WORK/kismet.log)"
    fail=1
fi

# ThreadSanitizer reports by kind; any in the filter code fails the run.  Others (the known
# packet and device lock-order baseline) are counted only.
python3 -I - "$WORK" <<'EOF' || fail=1
import glob, os, re, sys
kinds, ours = {}, []
for p in sorted(glob.glob(os.path.join(sys.argv[1], "tsan.*"))):
    with open(p, errors="replace") as f:
        for block in f.read().split("==================\n"):
            m = re.search(r"WARNING: ThreadSanitizer: ([^(\n]+)", block)
            if not m:
                continue
            kind = m.group(1).strip()
            kinds[kind] = kinds.get(kind, 0) + 1
            if re.search(r"\b(packet|class)_filter\.(cc|h):\d+", block):
                ours.append(block)
for k, n in sorted(kinds.items()):
    print(f"tsan: {n} {k}")
if ours:
    print(f"FAIL: {len(ours)} ThreadSanitizer reports in the filter code; the first:")
    print("\n".join(ours[0].splitlines()[:40]))
    sys.exit(1)
EOF

if [ $fail = 0 ]; then echo "PASS filter read-back"; else tail -20 "$WORK/kismet.log"; echo "FAIL filter read-back"; fi
exit $fail
