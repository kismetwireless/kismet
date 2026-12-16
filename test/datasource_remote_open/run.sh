#!/bin/bash
# Remote and local capture tools whose source open is answered late, never, or by a report for
# an open sent on an earlier connection.  Each scenario runs its own Kismet server, with
# openfake.py capture tools over TCP, websocket or local IPC; most take a minute or more (the
# open deadline is 60 s), so run them in parallel with the audit tools' shard.sh.
#
# Usage: test/datasource_remote_open/run.sh [kismet build dir] [scenario...]
# Needs python3; the local scenario reads /proc (Linux).  Uses port $REMOTE_OPEN_TEST_PORT (2691 by default) and that port + 1000 for
# remote capture, on 127.0.0.1; refuses to start if either is already listening.  KEEP=1
# keeps the work dirs.

HERE=$(cd "$(dirname "$0")" && pwd)
K=$(cd "${1:-$HERE/../..}" && pwd) || exit 2
shift
PORT=${REMOTE_OPEN_TEST_PORT:-2691}
case "$PORT" in
    ''|*[!0-9]*) echo "REMOTE_OPEN_TEST_PORT must be a number"; exit 2 ;;
esac
[ -x "$K/kismet" ] || { echo "no kismet binary in $K"; exit 2; }
WORK=$(mktemp -d) || { echo "mktemp failed"; exit 2; }
if [ -n "$KEEP" ]; then echo "work dir: $WORK"; else trap 'rm -rf "$WORK"' EXIT; fi

ORDER="tcp-new-noreply ws-new-noreply tcp-known-noreply ws-known-noreply local-noreply
       tcp-new-fail ws-new-fail tcp-known-fail ws-known-fail
       tcp-known-slow25 tcp-known-slow45 tcp-known-late65 tcp-known-edge60
       tcp-known-replaced ws-known-stale tcp-known-stale-closed ws-known-stale-closed
       tcp-known-cycles"

fail=0
for sc in ${@:-$ORDER}; do
    mkdir -p "$WORK/$sc"
    python3 -I "$HERE/remote_open.py" "$K" "$sc" "$PORT" "$((PORT + 1000))" "$WORK/$sc" || fail=1
done

exit $fail
