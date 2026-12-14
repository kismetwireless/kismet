#!/bin/bash
# Runs ws_fragment_server.py modes in parallel against a websocket-enabled helper.
#
#   ws_fragment_run.sh HELPER OUTDIR [mode...]
#
# Each mode listens on its own ephemeral 127.0.0.1 port and has a hard timeout.
# Writes OUTDIR/<mode>.log (helper output) and OUTDIR/<mode>.result, prints the
# RESULT lines, and exits 1 if any mode failed or printed no result.

set -u

HELPER=${1:?helper}
OUT=${2:?outdir}
shift 2

HERE=$(cd "$(dirname "$0")" && pwd)
MODES=${*:-small big cont tiny zerofinal tcpsplit smallsplit v2ping pingmid twomsgs atcap oversize oversizetail closemid closerst}

[ -x "$HELPER" ] || { echo "no helper $HELPER"; exit 2; }
mkdir -p "$OUT" || exit 2

# An empty Ethernet pcap; the helper only probes it before connecting
PCAP="$OUT/wsfrag.pcap"
printf '\xd4\xc3\xb2\xa1\x02\x00\x04\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff\x00\x00\x01\x00\x00\x00' > "$PCAP" || exit 2

for m in $MODES; do
    echo "$m"
done | xargs -P 16 -I{} sh -c 'python3 -I "$0" --helper "$1" --pcap "$2" --mode "$4" --log "$3/$4.log" > "$3/$4.result" 2>&1' \
    "$HERE/ws_fragment_server.py" "$HELPER" "$PCAP" "$OUT" {}

rc=0
for m in $MODES; do
    line=$(grep '^RESULT ' "$OUT/$m.result" 2>/dev/null | tail -1)
    if [ -z "$line" ]; then
        echo "RESULT $m FAIL no result"
        rc=1
        continue
    fi
    echo "$line"
    case "$line" in
        "RESULT $m PASS"*) ;;
        *) rc=1 ;;
    esac
done
exit $rc
