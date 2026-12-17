#!/bin/bash
# IPC helper close grace (T-412) and SIGCHLD reaping (T-414), end to end against a built tree.
#
#   IPC_GRACE_FAKECAP=/path/to/fakecap.py test/ipc_grace/run.sh TREE [scenario...]
#
# A closed local helper sees its pipes close, gets SIGTERM 1.5 s later if still running and
# SIGKILL at 2 s; a source re-opened meanwhile launches its new helper once the old one is gone
# (T-419; the reopen-* scenarios hold a lock file as a helper holds its device); at exit the
# server waits for them the same way; helper exits are reaped on
# SIGCHLD.  The fake helper is fakecap (the kismet-audit harness) run in-process by termwrap.py.
# One server per scenario, on IPC_GRACE_PORT (default 2771; refused if already listening), with
# its own homedir under TMPDIR.  Prints "ok NAME: ..." or "FAIL NAME: ..." per scenario; KEEP=1
# keeps the work dirs.  Needs python3, curl, /proc; exit-graceful needs capture_cell_at built.
set -u

ORDER="close-eof close-term close-kill exit-eof exit-kill exit-probe exit-probe-quiet exit-probe-list exit-graceful exit-latency sigchld-ignored many-sources real-helper reopen-busy reopen-kill reopen-editor reopen-shutdown reopen-retry reopen-remote reopen-takeover"

TREE=$(readlink -f "${1:?usage: run.sh TREE [scenario...]}")
shift
PORT=${IPC_GRACE_PORT:-2771}
FAKECAP=${IPC_GRACE_FAKECAP:-}
HERE=$(dirname "$(readlink -f "$0")")
IPCG="python3 -I $HERE/ipcg.py"
URL=http://127.0.0.1:$PORT
CREDS=test:ipcgrace

[ -x "$TREE/kismet" ] || { echo "run.sh: no $TREE/kismet" >&2; exit 2; }
[ -n "$FAKECAP" ] && [ -r "$FAKECAP" ] || { echo "run.sh: set IPC_GRACE_FAKECAP to fakecap.py" >&2; exit 2; }

port_busy() {
    ss -ltnH 2>/dev/null | awk '{ print $4 }' | grep -qE "[:.]$1\$"
}

WORK=""
SPID=""

# start_server NAME SOURCE-LINES-FILE [launcher...]: helpers in $WORK/bin wrap termwrap.py
start_server() {
    local name=$1 srcfile=$2
    shift 2

    if port_busy "$PORT"; then
        echo "FAIL $name: port $PORT already listening"
        return 1
    fi

    WORK=$(mktemp -d "${TMPDIR:-/tmp}/ipcg-$name.XXXXXX") || { echo "FAIL $name: mktemp"; return 1; }
    mkdir -p "$WORK/home" "$WORK/bin" "$WORK/data/kismet"
    ln -s "$TREE/http_data" "$WORK/data/kismet/httpd"

    # linux_wifi probes through its helper; pcapfile probes in the server; WRAP names more
    local b
    for b in kismet_cap_pcapfile kismet_cap_linux_wifi ${WRAP:-}; do
        printf '#!/bin/sh\nexec python3 -I %s "$@"\n' "$HERE/termwrap.py" > "$WORK/bin/$b"
        chmod 755 "$WORK/bin/$b"
    done

    {
        cat "$srcfile"
        echo "httpd_port=$PORT"
        echo "httpd_bind_address=127.0.0.1"
        echo "httpd_username=${CREDS%%:*}"
        echo "httpd_password=${CREDS#*:}"
        echo "remote_capture_enabled=false"
        echo "enable_logging=false"
        echo "helper_binary_path=${HELPERS:-$WORK/bin}"
    } > "$WORK/override.conf"

    export TW_FAKECAP=$FAKECAP TW_MARK=$WORK/marks
    export KISMET_LOCK_ORDER_ABORT=1

    "$@" "$TREE/kismet" --no-ncurses --no-plugins --confdir "$TREE/conf" --datadir "$WORK/data" \
        --homedir "$WORK/home" --override "$WORK/override.conf" > "$WORK/kismet.out" 2>&1 < /dev/null &
    SPID=$!

    if ! $IPCG up "$URL" "$CREDS" "$SPID" 60 > "$WORK/up.out"; then
        echo "FAIL $name: server not up: $(cat "$WORK/up.out"); $(tail -3 "$WORK/kismet.out" | tr '\n' ' ')"
        stop_server
        return 1
    fi
    return 0
}

stop_server() {
    if [ -n "$SPID" ] && kill -0 "$SPID" 2>/dev/null; then
        kill -TERM "$SPID"
        $IPCG gone "$SPID" 10 > /dev/null || kill -KILL "$SPID"
        wait "$SPID" 2>/dev/null
    fi
    SPID=""
}

# Every helper PID termwrap recorded that is still running (an orphan after the server's exit)
kill_leftovers() {
    local p
    [ -r "$WORK/marks" ] || return 0
    for p in $(awk '$2 == "start" { print $1 }' "$WORK/marks" | sort -u); do
        [ -e "/proc/$p" ] && kill -KILL "$p" 2>/dev/null
    done
    return 0
}

live_helpers() {
    local p n=0
    [ -r "$WORK/marks" ] || { echo 0; return; }
    for p in $(awk '$2 == "start" { print $1 }' "$WORK/marks" | sort -u); do
        [ -e "/proc/$p" ] && n=$((n + 1))
    done
    echo $n
}

# mark EVENT [PID]: the first time termwrap recorded EVENT
mark() {
    [ -r "$WORK/marks" ] || return 0
    awk -v e="$1" -v p="${2:-}" '$2 == e && (p == "" || $1 == p) { print $3; exit }' "$WORK/marks"
}

finish() {
    stop_server
    kill_leftovers
    echo "work dir: $WORK"
}

now() {
    python3 -I -c 'import time; print("%.6f" % time.monotonic())'
}

# between LO HI X: LO <= X <= HI, in seconds
between() {
    awk -v lo="$1" -v hi="$2" -v x="$3" 'BEGIN { exit !(x != "" && x >= lo && x <= hi) }'
}

sub() {
    awk -v a="$1" -v b="$2" 'BEGIN { printf "%.3f", a - b }'
}

one_source() {
    echo "source=fake0:type=pcapfile,name=g1,retry=false,uuid=00000000-0000-0000-0000-0000000a0001" > "$1"
}
U1=00000000-0000-0000-0000-0000000a0001

# The helper exits on its own when its pipes close: its cleanup finishes, no signal
sc_close_eof() {
    local n=close-eof
    export TW_EOF=exit TW_TERM=handle TW_DELAY_MS=300
    one_source "$TMPDIR/$n.src"
    start_server $n "$TMPDIR/$n.src" || return
    local pid t0 gone
    pid=$($IPCG running "$URL" "$CREDS" 1 30 | awk '{ print $2 }')
    t0=$($IPCG close "$URL" "$CREDS" $U1)
    gone=$($IPCG gone "$pid" 4)
    local cleaned sigterm
    cleaned=$(mark cleaned "$pid"); sigterm=$(mark sigterm "$pid")
    if [ -n "$cleaned" ] && [ -z "$sigterm" ] && [ "$gone" != alive ] && between 0 1.5 "$(sub "$cleaned" "$t0")"; then
        echo "ok $n: cleaned up $(sub "$cleaned" "$t0") s after the close, no SIGTERM, reaped at $(sub "$gone" "$t0") s"
    else
        echo "FAIL $n: cleaned=${cleaned:-none} sigterm=${sigterm:-none} close=$t0 gone=$gone"
    fi
    finish
}

# The helper ignores its closed pipes but handles SIGTERM: SIGTERM at 1.5 s
sc_close_term() {
    local n=close-term
    export TW_EOF=stay TW_TERM=handle TW_DELAY_MS=200
    one_source "$TMPDIR/$n.src"
    start_server $n "$TMPDIR/$n.src" || return
    local pid t0 gone
    pid=$($IPCG running "$URL" "$CREDS" 1 30 | awk '{ print $2 }')
    t0=$($IPCG close "$URL" "$CREDS" $U1)
    gone=$($IPCG gone "$pid" 4)
    local cleaned sigterm
    cleaned=$(mark cleaned "$pid"); sigterm=$(mark sigterm "$pid")
    if [ -n "$sigterm" ] && [ -n "$cleaned" ] && [ "$gone" != alive ] && between 1.25 1.75 "$(sub "$sigterm" "$t0")" &&
            ! grep -q "killed it" "$WORK/kismet.out"; then
        echo "ok $n: SIGTERM $(sub "$sigterm" "$t0") s after the close, cleaned up, reaped at $(sub "$gone" "$t0") s"
    else
        echo "FAIL $n: sigterm=${sigterm:-none} cleaned=${cleaned:-none} close=$t0 gone=$gone"
    fi
    finish
}

# The helper ignores its pipes and SIGTERM: SIGKILL at 2 s, one INFO line
sc_close_kill() {
    local n=close-kill
    export TW_EOF=stay TW_TERM=ignore
    one_source "$TMPDIR/$n.src"
    start_server $n "$TMPDIR/$n.src" || return
    local pid t0 gone took
    pid=$($IPCG running "$URL" "$CREDS" 1 30 | awk '{ print $2 }')
    t0=$($IPCG close "$URL" "$CREDS" $U1)
    gone=$($IPCG gone "$pid" 4)
    took=$(sub "$gone" "$t0")
    sleep 0.3
    local lines
    lines=$(grep -c "(PID $pid) did not exit after it was closed; killed it" "$WORK/kismet.out")
    if [ "$gone" != alive ] && between 1.75 2.35 "$took" && [ "$lines" = 1 ]; then
        echo "ok $n: killed and reaped $took s after the close, $lines INFO line"
    else
        echo "FAIL $n: gone=$gone after ${took} s, INFO lines $lines"
    fi
    finish
}

# server_exit_at: SIGTERM the server, print the monotonic time it was gone (or "alive")
server_exit() {
    kill -TERM "$SPID"
    $IPCG gone "$SPID" "$1"
}

# At exit the server waits for the helper's own cleanup
sc_exit_eof() {
    local n=exit-eof
    export TW_EOF=exit TW_TERM=handle TW_DELAY_MS=500
    one_source "$TMPDIR/$n.src"
    start_server $n "$TMPDIR/$n.src" || return
    local pid gone
    pid=$($IPCG running "$URL" "$CREDS" 1 30 | awk '{ print $2 }')
    gone=$(server_exit 10)
    wait "$SPID" 2>/dev/null
    local cleaned sigterm alive=0
    cleaned=$(mark cleaned "$pid"); sigterm=$(mark sigterm "$pid")
    [ -e "/proc/$pid" ] && alive=1
    if [ "$gone" != alive ] && [ -n "$cleaned" ] && [ -z "$sigterm" ] && [ $alive = 0 ] &&
            between 0 100 "$(sub "$gone" "$cleaned")"; then
        echo "ok $n: helper cleaned up $(sub "$gone" "$cleaned") s before the server was gone, no SIGTERM"
    else
        echo "FAIL $n: server gone=$gone cleaned=${cleaned:-none} sigterm=${sigterm:-none} helper alive=$alive"
    fi
    SPID=""
    finish
}

# At exit a helper ignoring its pipes and SIGTERM is killed, not orphaned
sc_exit_kill() {
    local n=exit-kill
    export TW_EOF=stay TW_TERM=ignore
    one_source "$TMPDIR/$n.src"
    start_server $n "$TMPDIR/$n.src" || return
    local pid t0 gone
    pid=$($IPCG running "$URL" "$CREDS" 1 30 | awk '{ print $2 }')
    t0=$(now)
    gone=$(server_exit 10)
    wait "$SPID" 2>/dev/null
    sleep 0.1
    local alive=0
    [ -e "/proc/$pid" ] && alive=1
    if [ "$gone" != alive ] && [ $alive = 0 ] && between 0 3.2 "$(sub "$gone" "$t0")"; then
        echo "ok $n: server gone $(sub "$gone" "$t0") s after SIGTERM, helper killed, not orphaned"
    else
        echo "FAIL $n: server gone=$gone ($(sub "${gone/alive/0}" "$t0") s), helper still alive=$alive"
    fi
    SPID=""
    finish
}

# At exit a probe still in flight (no type=, probe never answered) leaves no helper behind
sc_exit_probe() {
    local n=exit-probe
    export TW_EOF=stay TW_TERM=ignore FC_PROBE=noreply
    echo "source=fake0:name=g1,retry=false,uuid=$U1" > "$TMPDIR/$n.src"
    start_server $n "$TMPDIR/$n.src" || return
    local i
    for i in $(seq 1 100); do
        [ -n "$(mark start)" ] && break
        sleep 0.1
    done
    local started t0 gone
    started=$(live_helpers)
    t0=$(now)
    gone=$(server_exit 10)
    wait "$SPID" 2>/dev/null
    sleep 0.1
    local left
    left=$(live_helpers)
    if [ "$started" -ge 1 ] && [ "$gone" != alive ] && [ "$left" = 0 ] && between 0 3.2 "$(sub "$gone" "$t0")"; then
        echo "ok $n: $started probing helper(s), server gone $(sub "$gone" "$t0") s after SIGTERM, none left"
    else
        echo "FAIL $n: probing helpers $started, server gone=$gone, $left helper(s) still running"
    fi
    SPID=""
    finish
}

# At exit three probes and an interface list in flight, helpers exiting on their closed pipes:
# a quick exit, no helper left, no error lines (from the round 2 delta audit)
sc_exit_probe_list() {
    local n=exit-probe-list
    export TW_EOF=exit TW_TERM=default TW_DELAY_MS=0 FC_PROBE=noreply FC_LIST=noreply
    {
        echo "source=fake0:name=g1,retry=false,uuid=$U1"
        echo "source=fake1:name=g2,retry=false,uuid=00000000-0000-0000-0000-0000000a0002"
        echo "source=fake2:name=g3,retry=false,uuid=00000000-0000-0000-0000-0000000a0003"
    } > "$TMPDIR/$n.src"
    start_server $n "$TMPDIR/$n.src" || return
    local i
    for i in $(seq 1 100); do
        [ -n "$(mark start)" ] && break
        sleep 0.1
    done
    curl -s -m 30 -u "$CREDS" -o "$WORK/list.out" -w '%{http_code}\n' "$URL/datasource/list_interfaces.json" \
        > "$WORK/list.code" 2>&1 &
    local cpid=$!
    sleep 1.0
    local started t0 gone lines0
    started=$(live_helpers)
    lines0=$(wc -l < "$WORK/kismet.out")
    t0=$(now)
    gone=$(server_exit 10)
    wait "$SPID" 2>/dev/null
    wait "$cpid" 2>/dev/null
    sleep 0.1
    local left errs took
    left=$(live_helpers)
    took=$(sub "${gone/alive/99}" "$t0")
    errs=$(tail -n +$((lines0 + 1)) "$WORK/kismet.out" | grep -c -E '^ERROR|killed by signal|Process exited')
    if [ "$started" -ge 2 ] && [ "$gone" != alive ] && [ "$left" = 0 ] && [ "$errs" = 0 ] && between 0 2.0 "$took"; then
        echo "ok $n: $started helper(s), server gone $took s, list http $(cat "$WORK/list.code"), no errors, none left"
    else
        echo "FAIL $n: helpers $started, server gone=$gone ($took s), list $(cat "$WORK/list.code"), error lines $errs, $left left"
        tail -n +$((lines0 + 1)) "$WORK/kismet.out" | grep -E '^ERROR|killed by signal|Process exited' | head -3 | sed 's/^/    /'
    fi
    SPID=""
    finish
}

# At exit a graceful-close source (the real cellat helper, no modem: enabled=false) finishes its
# CLOSEREQ close and the server exits in about a second, not after the helper's close grace
sc_exit_graceful() {
    local n=exit-graceful
    [ -x "$TREE/capture_cell_at/kismet_cap_cell_at" ] || { echo "FAIL $n: no $TREE/capture_cell_at/kismet_cap_cell_at"; return; }
    local u=aaaaaaaa-0000-0000-0000-0000000a7409
    echo "source=cellat-usb9-9:type=cellat,name=at0,enabled=false,debug=false,uuid=$u" > "$TMPDIR/$n.src"
    HELPERS=$TREE/capture_cell_at start_server $n "$TMPDIR/$n.src" || return
    local out
    if ! out=$($IPCG running "$URL" "$CREDS" 1 60); then
        echo "FAIL $n: cellat source not running: $out"
        finish
        return
    fi
    sleep 2
    local t0 gone took lines0 late
    lines0=$(wc -l < "$WORK/kismet.out")
    t0=$(now)
    gone=$(server_exit 20)
    wait "$SPID" 2>/dev/null
    took=$(sub "${gone/alive/99}" "$t0")
    late=$(tail -n +$((lines0 + 1)) "$WORK/kismet.out" | grep -c 'did not finish closing')
    if [ "$gone" != alive ] && [ "$late" = 0 ] && between 0 3.0 "$took"; then
        echo "ok $n: server gone $took s after SIGTERM with a cellat source closing gracefully"
    else
        echo "FAIL $n: server gone=$gone ($took s), 'did not finish closing' lines $late"
    fi
    SPID=""
    finish
}

# At exit a probe in flight from a helper that exits on its closed pipes (as the capture framework
# does) and dies on SIGTERM: its pipes are closed at once, so no wait for the SIGTERM deadline
# and no close error logged during the shutdown
sc_exit_probe_quiet() {
    local n=exit-probe-quiet
    export TW_EOF=exit TW_TERM=default TW_DELAY_MS=0 FC_PROBE=noreply
    echo "source=fake0:name=g1,retry=false,uuid=$U1" > "$TMPDIR/$n.src"
    start_server $n "$TMPDIR/$n.src" || return
    local i
    for i in $(seq 1 100); do
        [ -n "$(mark start)" ] && break
        sleep 0.1
    done
    sleep 0.5
    local started t0 gone lines0
    started=$(live_helpers)
    lines0=$(wc -l < "$WORK/kismet.out")
    t0=$(now)
    gone=$(server_exit 10)
    wait "$SPID" 2>/dev/null
    sleep 0.1
    local left errs took
    left=$(live_helpers)
    took=$(sub "${gone/alive/99}" "$t0")
    errs=$(tail -n +$((lines0 + 1)) "$WORK/kismet.out" | grep -c -E '^ERROR|killed by signal|Process exited')
    if [ "$started" -ge 1 ] && [ "$gone" != alive ] && [ "$left" = 0 ] && [ "$errs" = 0 ] && between 0 1.0 "$took"; then
        echo "ok $n: $started probing helper(s), server gone $took s after SIGTERM, no errors, none left"
    else
        echo "FAIL $n: probing helpers $started, server gone=$gone ($took s), error lines $errs, $left left"
        tail -n +$((lines0 + 1)) "$WORK/kismet.out" | grep -E '^ERROR|killed by signal|Process exited' | head -3 | sed 's/^/    /'
    fi
    SPID=""
    finish
}

# The helper's exit is reaped on SIGCHLD: with its pipes held open by a child, the source closes
# 5 s (the idle window) after the exit is seen, so the excess over 5 s is the reaping delay
sc_exit_latency() {
    local n=exit-latency
    local count
    count=$(mktemp "$TMPDIR/$n.count.XXXXXX") || { echo "FAIL $n: mktemp"; return; }
    export TW_EOF=exit TW_TERM=handle TW_DELAY_MS=0 TW_SLEEPER=12 TW_STATUS=3 FC_COUNT=$count
    export FC_EXIT_AFTER_L1=2 FC_EXIT_AFTER_L2=2.33 FC_EXIT_AFTER_L3=2.67
    {
        echo "source=fake0:type=pcapfile,name=g1,retry=false,uuid=00000000-0000-0000-0000-0000000a0001"
        echo "source=fake1:type=pcapfile,name=g2,retry=false,uuid=00000000-0000-0000-0000-0000000a0002"
        echo "source=fake2:type=pcapfile,name=g3,retry=false,uuid=00000000-0000-0000-0000-0000000a0003"
    } > "$TMPDIR/$n.src"
    start_server $n "$TMPDIR/$n.src" || return
    local out
    out=$($IPCG running "$URL" "$CREDS" 3 30)
    local u pid closed ex lat good=0 lats="" texts="" pollers=""
    # Polled together: the three exits are a third of a second apart
    while read -r u pid; do
        $IPCG closed "$URL" "$CREDS" "$u" 15 > "$WORK/closed-$u" &
        pollers="$pollers $!"
    done <<< "$out"
    wait $pollers
    while read -r u pid; do
        closed=$(cat "$WORK/closed-$u")
        ex=$(mark exit "$pid")
        lat=$(sub "$(sub "${closed%% *}" "$ex")" 5)
        lats="$lats $lat"
        case "$closed" in
            *"Process exited with status 3"*) ;;
            *) texts="$texts [$u: ${closed#* }]" ;;
        esac
        between -0.05 0.15 "$lat" && good=$((good + 1))
    done <<< "$out"
    if [ $good = 3 ] && [ -z "$texts" ]; then
        echo "ok $n: exit seen within 150 ms in 3/3 (excess over the 5 s idle window:$lats s)"
    else
        echo "FAIL $n: $good/3 within 150 ms (excess:$lats s)${texts:+ wrong reasons:$texts}"
    fi
    finish
}

# A server started with SIGCHLD ignored still gets its helpers' exit statuses
sc_sigchld_ignored() {
    local n=sigchld-ignored
    export FC_DIE=open TW_TERM=default
    one_source "$TMPDIR/$n.src"
    start_server $n "$TMPDIR/$n.src" python3 -I -c \
        'import os, signal, sys; signal.signal(signal.SIGCHLD, signal.SIG_IGN); os.execv(sys.argv[1], sys.argv[1:])' || return
    local err
    err=$($IPCG error "$URL" "$CREDS" $U1 20)
    case "$err" in
        *"Process exited with status 1"*) echo "ok $n: open failure reported as \"$err\"" ;;
        *) echo "FAIL $n: error reason \"$err\"" ;;
    esac
    finish
}

# 50 sources: 25 closed through the API (no zombies, all reaped), 25 still open at exit
sc_many_sources() {
    local n=many-sources i
    export TW_EOF=exit TW_TERM=handle TW_DELAY_MS=100
    for i in $(seq 1 50); do
        printf 'source=fake%d:type=pcapfile,name=m%d,retry=false,uuid=00000000-0000-0000-0000-0000000b%04d\n' $i $i $i
    done > "$TMPDIR/$n.src"
    start_server $n "$TMPDIR/$n.src" || return
    local out
    if ! out=$($IPCG running "$URL" "$CREDS" 50 120); then
        echo "FAIL $n: $out"
        finish
        return
    fi
    local closing
    closing=$(echo "$out" | sort | head -25 | awk '{ print $1 }')
    $IPCG close "$URL" "$CREDS" $closing > /dev/null
    sleep 3
    local zombies left_closed=0 p
    zombies=$($IPCG zombies "$SPID" | wc -l)
    for p in $(echo "$out" | sort | head -25 | awk '{ print $2 }'); do
        [ -e "/proc/$p" ] && left_closed=$((left_closed + 1))
    done
    local t0 gone
    t0=$(now)
    gone=$(server_exit 15)
    wait "$SPID" 2>/dev/null
    sleep 0.2
    local left
    left=$(live_helpers)
    if [ "$zombies" = 0 ] && [ $left_closed = 0 ] && [ "$gone" != alive ] && [ "$left" = 0 ]; then
        echo "ok $n: 25 closed and reaped within 3 s (0 zombies), exit with 25 open took $(sub "$gone" "$t0") s, none left"
    else
        echo "FAIL $n: zombies $zombies, closed still running $left_closed, server gone=$gone, helpers left $left"
    fi
    SPID=""
    finish
}

# The real pcapfile helper closes through the framework's own shutdown, not killed by SIGTERM
sc_real_helper() {
    local n=real-helper
    [ -x "$TREE/kismet_cap_pcapfile" ] || { echo "FAIL $n: no $TREE/kismet_cap_pcapfile"; return; }
    $IPCG pcap "$TMPDIR/$n.pcap" 200
    echo "source=$TMPDIR/$n.pcap:type=pcapfile,name=g1,realtime=true,pps=2,retry=false,uuid=$U1" > "$TMPDIR/$n.src"
    HELPERS=$TREE start_server $n "$TMPDIR/$n.src" || return
    local pid t0 gone
    pid=$($IPCG running "$URL" "$CREDS" 1 30 | awk '{ print $2 }')
    sleep 1
    local before
    before=$(grep -c "cf handler shutdown" "$WORK/kismet.out")
    t0=$($IPCG close "$URL" "$CREDS" $U1)
    gone=$($IPCG gone "$pid" 4)
    sleep 0.2
    local after killed
    after=$(grep -c "cf handler shutdown" "$WORK/kismet.out")
    killed=$(grep -c "killed it" "$WORK/kismet.out")
    if [ "$gone" != alive ] && [ "$after" -gt "$before" ] && [ "$killed" = 0 ] && between 0 1.5 "$(sub "$gone" "$t0")"; then
        echo "ok $n: kismet_cap_pcapfile ran its framework shutdown and was reaped $(sub "$gone" "$t0") s after the close"
    else
        echo "FAIL $n: gone=$gone ($(sub "${gone/alive/0}" "$t0") s), shutdown lines $before -> $after, killed lines $killed"
    fi
    finish
}

# next_start PID: "pid time" of the first helper started after PID
next_start() {
    [ -r "$WORK/marks" ] || return 0
    awk -v p="$1" '$2 == "start" && $1 == p { seen = 1; next } seen && $2 == "start" { print $1, $3; exit }' \
        "$WORK/marks"
}

# reopen_check NAME OLD-PID CLOSE-TIME OPEN-RESULT LO HI: the open answered 200, its helper
# started LO..HI s after the close, after the old one was gone (its exit mark, or GONE-TIME
# in $GONE_AT), never finding the device busy, and the source is running again
reopen_check() {
    local n=$1 pid=$2 t0=$3 res=$4 lo=$5 hi=$6
    local code=${res%% *} next npid nat busy exited took run
    next=$(next_start "$pid"); npid=${next%% *}; nat=${next#* }
    busy=$(mark busy); exited=${GONE_AT:-$(mark exit "$pid")}
    took=$(sub "${nat:-0}" "$t0")
    run=$($IPCG running "$URL" "$CREDS" 1 10 | awk '{ print $2 }')
    if [ "$code" = 200 ] && [ -n "$npid" ] && [ -z "$busy" ] && [ ! -e "/proc/$pid" ] &&
            between "$lo" "$hi" "$took" && { [ -z "$exited" ] || between -0.05 100 "$(sub "$nat" "$exited")"; } &&
            [ "$run" = "$npid" ]; then
        echo "ok $n: open answered 200, new helper started $took s after the close${exited:+, $(sub "$nat" "$exited") s after the old one was gone}, device never busy"
    else
        echo "FAIL $n: open http $code, new helper ${npid:-none} at $took s (want $lo..$hi), old gone ${exited:-?}, busy ${busy:-no}, running pid ${run:-none}"
    fi
}

# Closed and re-opened at once through the API while the closed helper still holds its device
# for 1.2 s after its pipes close: the new helper starts once the old one has exited and opens
# on the first try (on master the open fails busy)
sc_reopen_busy() {
    local n=reopen-busy
    export TW_EOF=exit TW_TERM=handle TW_DELAY_MS=1200 TW_LOCK=$TMPDIR/$n.lock
    one_source "$TMPDIR/$n.src"
    start_server $n "$TMPDIR/$n.src" || return
    local pid t0 res
    pid=$($IPCG running "$URL" "$CREDS" 1 30 | awk '{ print $2 }')
    t0=$($IPCG close "$URL" "$CREDS" $U1)
    res=$($IPCG open "$URL" "$CREDS" $U1 30)
    reopen_check $n "$pid" "$t0" "$res" 1.0 1.9
    finish
}

# The closed helper ignores its pipes and SIGTERM: the open waits for the SIGKILL at 2 s
sc_reopen_kill() {
    local n=reopen-kill
    export TW_EOF=stay TW_TERM=ignore TW_LOCK=$TMPDIR/$n.lock
    one_source "$TMPDIR/$n.src"
    start_server $n "$TMPDIR/$n.src" || return
    local pid t0 res
    pid=$($IPCG running "$URL" "$CREDS" 1 30 | awk '{ print $2 }')
    t0=$($IPCG close "$URL" "$CREDS" $U1)
    res=$($IPCG open "$URL" "$CREDS" $U1 30)
    reopen_check $n "$pid" "$t0" "$res" 1.9 2.8
    finish
}

# The definition editor's reopenWith and resetOptions (close, update_definition, open) on the
# real cellat helper, which closes gracefully: each open waits out the graceful close and then
# the old helper's exit, and the changed definition is the one opened
sc_reopen_editor() {
    local n=reopen-editor
    local real=$TREE/capture_cell_at/kismet_cap_cell_at
    [ -x "$real" ] || { echo "FAIL $n: no $real"; return; }
    export TW_LOCK=$TMPDIR/$n.lock TW_EXEC=$real
    local u=aaaaaaaa-0000-0000-0000-0000000a7419
    echo "source=cellat-usb9-9:type=cellat,name=at0,enabled=false,debug=false,uuid=$u" > "$TMPDIR/$n.src"
    WRAP=kismet_cap_cell_at start_server $n "$TMPDIR/$n.src" || return
    local pid out
    if ! out=$($IPCG running "$URL" "$CREDS" 1 60); then
        echo "FAIL $n: cellat source not running: $out"
        finish
        return
    fi
    pid=$(echo "$out" | awk '{ print $2 }')
    sleep 1
    local change res t0 gp up def fails=""
    for change in '{"options":{"debug":"true"}}' '{"clear":["debug"]}'; do
        t0=$($IPCG close "$URL" "$CREDS" $u)
        $IPCG gone "$pid" 15 > "$WORK/gone.$pid" &
        gp=$!
        up=$($IPCG update "$URL" "$CREDS" $u "$change")
        res=$($IPCG open "$URL" "$CREDS" $u 60)
        wait $gp
        def=$($IPCG def "$URL" "$CREDS" $u)
        local r
        r=$(GONE_AT=$(cat "$WORK/gone.$pid") reopen_check $n "$pid" "$t0" "$res" 0 10)
        case "$change:$def" in
            *debug*true*:*debug=true*) ;;
            *clear*:*debug=true*) r="FAIL $n: debug override not cleared: $def" ;;
            *clear*:*) ;;
            *) r="FAIL $n: definition not changed: $def" ;;
        esac
        [ "$up" = 200 ] || r="FAIL $n: update_definition http $up"
        case "$r" in
            ok*) echo "  $change: ${r#ok $n: }" ;;
            *) fails="$fails${fails:+; }$change: ${r#FAIL $n: }" ;;
        esac
        pid=$(next_start "$pid"); pid=${pid%% *}
        [ -n "$pid" ] || break
        sleep 1
    done
    if [ -z "$fails" ]; then
        echo "ok $n: reopenWith and resetOptions each opened once the old helper was gone, never busy"
    else
        echo "FAIL $n: $fails"
    fi
    finish
}

# Kismet shuts down while an open waits for the old helper: the open is answered (failed), no
# new helper starts, and the exit isn't held up
sc_reopen_shutdown() {
    local n=reopen-shutdown
    export TW_EOF=stay TW_TERM=ignore TW_LOCK=$TMPDIR/$n.lock
    one_source "$TMPDIR/$n.src"
    start_server $n "$TMPDIR/$n.src" || return
    local pid op
    pid=$($IPCG running "$URL" "$CREDS" 1 30 | awk '{ print $2 }')
    $IPCG close "$URL" "$CREDS" $U1 > /dev/null
    $IPCG open "$URL" "$CREDS" $U1 30 > "$WORK/open.out" &
    op=$!
    sleep 0.5
    local t1 gone
    t1=$(now)
    gone=$(server_exit 10)
    wait $op
    wait "$SPID" 2>/dev/null
    sleep 0.1
    local res code at next left crash
    res=$(cat "$WORK/open.out"); code=${res%% *}; at=${res#* }
    next=$(next_start "$pid")
    left=$(live_helpers)
    crash=$(grep -c -E 'terminate called|Uncaught|FATAL|promise' "$WORK/kismet.out")
    if [ "$gone" != alive ] && between 0 4.0 "$(sub "$gone" "$t1")" && [ "$code" != 200 ] &&
            between 0 5.0 "$(sub "$at" "$t1")" && [ -z "$next" ] && [ "$left" = 0 ] && [ "$crash" = 0 ]; then
        echo "ok $n: server gone $(sub "$gone" "$t1") s after SIGTERM, waiting open answered (http $code) in $(sub "$at" "$t1") s, no new helper, none left"
    else
        echo "FAIL $n: server gone=$gone, open http $code at $(sub "${at:-0}" "$t1") s, new helper ${next:-none}, $left left, crash lines $crash"
    fi
    SPID=""
    finish
}

# The 5 s auto-retry: the helper closes its pipes after 1 s but keeps its device until it is
# killed 2 s later; the retry opens the source again on its first try
sc_reopen_retry() {
    local n=reopen-retry
    local count
    count=$(mktemp "$TMPDIR/$n.count.XXXXXX") || { echo "FAIL $n: mktemp"; return; }
    export TW_EOF=stay TW_CLOSE=1 TW_TERM=ignore TW_LOCK=$TMPDIR/$n.lock FC_COUNT=$count FC_EXIT_AFTER_L1=1
    echo "source=fake0:type=pcapfile,name=g1,retry=true,uuid=$U1" > "$TMPDIR/$n.src"
    start_server $n "$TMPDIR/$n.src" || return
    local pid t0
    pid=$($IPCG running "$URL" "$CREDS" 1 30 | awk '{ print $2 }')
    $IPCG closed "$URL" "$CREDS" $U1 10 > /dev/null
    t0=$(mark eof "$pid")
    local i out run=""
    for i in $(seq 1 120); do
        if out=$($IPCG running "$URL" "$CREDS" 1 0.1 2>/dev/null); then
            run=$(echo "$out" | awk '{ print $2 }')
            [ "$run" != "$pid" ] && break
        fi
        run=""
        sleep 0.1
    done
    local next busy
    next=$(next_start "$pid"); busy=$(mark busy)
    if [ -n "$run" ] && [ "${next%% *}" = "$run" ] && [ -z "$busy" ] && [ ! -e "/proc/$pid" ]; then
        echo "ok $n: re-opened by the retry $(sub "${next#* }" "${t0:-0}") s after the helper closed its pipes, first try, never busy"
    else
        echo "FAIL $n: running pid ${run:-none} (old $pid), next helper ${next:-none}, busy ${busy:-no}"
    fi
    finish
}

# A remote capture source has no local helper: closed through the API, it reconnects and runs
# again with no wait
sc_reopen_remote() {
    local n=reopen-remote
    local rport=$((PORT + 1000)) ur=00000000-0000-0000-0000-0000000a0009
    if port_busy "$rport"; then
        echo "FAIL $n: port $rport already listening"
        return
    fi
    {
        echo "remote_capture_enabled=true"
        echo "remote_capture_listen=127.0.0.1"
        echo "remote_capture_port=$rport"
    } > "$TMPDIR/$n.src"
    start_server $n "$TMPDIR/$n.src" || return
    python3 -I "$FAKECAP" --connect 127.0.0.1:$rport --source "fake9:type=pcapfile,name=r1,uuid=$ur" \
        --uuid $ur --retry 5 > "$WORK/remote.out" 2>&1 < /dev/null &
    local rp=$!
    local out
    if ! out=$($IPCG running "$URL" "$CREDS" 1 20); then
        echo "FAIL $n: remote source not running: $out"
        kill -TERM $rp 2>/dev/null
        wait $rp 2>/dev/null
        finish
        return
    fi
    local t0 i up=""
    t0=$($IPCG close "$URL" "$CREDS" $ur)
    $IPCG closed "$URL" "$CREDS" $ur 5 > /dev/null
    for i in $(seq 1 60); do
        if $IPCG running "$URL" "$CREDS" 1 0.1 > /dev/null 2>&1; then
            up=$(now)
            break
        fi
        sleep 0.1
    done
    kill -TERM $rp 2>/dev/null
    wait $rp 2>/dev/null
    local starts
    starts=$(awk '$2 == "start"' "$WORK/marks" 2>/dev/null | wc -l)
    if [ -n "$up" ] && [ "$starts" = 0 ]; then
        echo "ok $n: remote source running again $(sub "$up" "$t0") s after the close, no local helper"
    else
        echo "FAIL $n: running again=${up:-no}, local helpers started $starts"
    fi
    finish
}

# An open parked on a remote source's graceful close (its capture tool ignores the CLOSEREQ) is
# answered, as replaced, when a new remote connection takes the source over; on master it was
# dropped and the API call waited out its 90 s bound
sc_reopen_takeover() {
    local n=reopen-takeover
    local rport=$((PORT + 1000)) ur=00000000-0000-0000-0000-0000000a0019
    if port_busy "$rport"; then
        echo "FAIL $n: port $rport already listening"
        return
    fi
    {
        echo "remote_capture_enabled=true"
        echo "remote_capture_listen=127.0.0.1"
        echo "remote_capture_port=$rport"
    } > "$TMPDIR/$n.src"
    start_server $n "$TMPDIR/$n.src" || return
    local gc="python3 -I $HERE/gracecap.py --connect 127.0.0.1:$rport --source fake9:type=pcapfile,name=r1,uuid=$ur --uuid $ur"
    GC_FAKECAP=$FAKECAP $gc > "$WORK/remote1.out" 2>&1 < /dev/null &
    local r1=$! r2="" out
    if ! out=$($IPCG running "$URL" "$CREDS" 1 20); then
        echo "FAIL $n: remote source not running: $out"
        kill -TERM $r1 2>/dev/null
        wait $r1 2>/dev/null
        finish
        return
    fi
    $IPCG close "$URL" "$CREDS" $ur > /dev/null
    $IPCG open "$URL" "$CREDS" $ur 100 > "$WORK/open.out" &
    local op=$!
    sleep 0.5
    local t1
    t1=$(now)
    GC_FAKECAP=$FAKECAP $gc > "$WORK/remote2.out" 2>&1 < /dev/null &
    r2=$!
    wait $op
    local res code at took run starts
    res=$(cat "$WORK/open.out"); code=${res%% *}; at=${res#* }
    took=$(sub "$at" "$t1")
    run=$($IPCG running "$URL" "$CREDS" 1 10 > /dev/null && echo yes)
    starts=$(awk '$2 == "start"' "$WORK/marks" 2>/dev/null | wc -l)
    kill -TERM $r1 $r2 2>/dev/null
    wait $r1 $r2 2>/dev/null
    if [ "$code" != 200 ] && [ "$code" != 0 ] && between 0 5.0 "$took" && [ "$run" = yes ] && [ "$starts" = 0 ]; then
        echo "ok $n: the waiting open was answered (http $code) $took s after the takeover; the new remote runs the source"
    else
        echo "FAIL $n: open http $code $took s after the takeover (want an answer within 5 s), running=${run:-no}, local helpers $starts"
    fi
    finish
}

mkdir -p "${TMPDIR:=$(mktemp -d)}"
export TMPDIR

[ $# -gt 0 ] || set -- $ORDER
rc=0
for sc in "$@"; do
    case "$sc" in
        close-eof) sc_close_eof ;;
        close-term) sc_close_term ;;
        close-kill) sc_close_kill ;;
        exit-eof) sc_exit_eof ;;
        exit-kill) sc_exit_kill ;;
        exit-probe) sc_exit_probe ;;
        exit-probe-quiet) sc_exit_probe_quiet ;;
        exit-probe-list) sc_exit_probe_list ;;
        exit-graceful) sc_exit_graceful ;;
        exit-latency) sc_exit_latency ;;
        sigchld-ignored) sc_sigchld_ignored ;;
        many-sources) sc_many_sources ;;
        real-helper) sc_real_helper ;;
        reopen-busy) sc_reopen_busy ;;
        reopen-kill) sc_reopen_kill ;;
        reopen-editor) sc_reopen_editor ;;
        reopen-shutdown) sc_reopen_shutdown ;;
        reopen-retry) sc_reopen_retry ;;
        reopen-remote) sc_reopen_remote ;;
        reopen-takeover) sc_reopen_takeover ;;
        *) echo "FAIL $sc: unknown scenario"; rc=1 ;;
    esac
    unset TW_EOF TW_TERM TW_DELAY_MS TW_SLEEPER TW_STATUS TW_LOCK TW_EXEC TW_CLOSE FC_PROBE FC_LIST FC_DIE \
        FC_COUNT FC_EXIT_AFTER_L1 FC_EXIT_AFTER_L2 FC_EXIT_AFTER_L3
done
exit $rc
