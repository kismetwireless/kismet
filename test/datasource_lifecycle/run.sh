#!/bin/bash
# Remote capture connections through their lifecycle: several frames in one websocket message,
# a remote taking a source over while the old connection fails, the hop group re-split against
# a channel lock, and a channel lock or hop rate kept through a reconnect or a split.  Each
# scenario runs its own Kismet server with lcfake.py remote capture tools over TCP or a
# websocket; run them in parallel with the audit tools' shard.sh.
#
# Usage: test/datasource_lifecycle/run.sh [kismet build dir] [scenario...]
# Needs python3 and /proc (Linux).  Uses port $LIFECYCLE_TEST_PORT (2741 by default) and that
# port + 1000 for remote capture, on 127.0.0.1.  KEEP=1 keeps the work dirs.
# takeover-during-teardown, malformed-after-takeover and ws-takeover-mid-message race a takeover
# against a failing connection; with KIS_LIFECYCLE_SHIM=1 and a server built with the shim that
# sleeps in handle_error and before a PACKET frame, they hit the race every time.

HERE=$(cd "$(dirname "$0")" && pwd)
K=$(cd "${1:-$HERE/../..}" && pwd) || exit 2
shift
PORT=${LIFECYCLE_TEST_PORT:-2741}
case "$PORT" in
    ''|*[!0-9]*) echo "LIFECYCLE_TEST_PORT must be a number"; exit 2 ;;
esac
[ -x "$K/kismet" ] || { echo "no kismet binary in $K"; exit 2; }
WORK=$(mktemp -d) || { echo "mktemp failed"; exit 2; }
if [ -n "$KEEP" ]; then echo "work dir: $WORK"; else trap 'rm -rf "$WORK"' EXIT; fi

ORDER="resplit-fixed ws-multiframe ws-partial-tail ws-too-many-frames ws-newsource-then-frames
       takeover-during-teardown malformed-after-takeover ws-takeover-mid-message
       remote-reconnect-fixed split-keeps-peer-rate"

fail=0
for sc in ${@:-$ORDER}; do
    mkdir -p "$WORK/$sc"
    python3 -I "$HERE/lifecycle.py" "$K" "$sc" "$PORT" "$((PORT + 1000))" "$WORK/$sc" || fail=1
done

exit $fail
