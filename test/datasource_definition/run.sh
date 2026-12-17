#!/bin/bash
# Source definitions with an unquoted comma list (T-371), through a Kismet build: the server
# warns once per definition about each value whose commas it split, names the option that was
# dropped, never shows a secret or a token it can't show safely, and redacts the strays after a
# secret option everywhere the definition is shown (messages, the source list, kismetdb).
#
#   rest        the same definition added through the API four times: one warning
#   swallowed   a stray before type=: the warning comes before the probe it causes
#   config      kismet.source= with a list warns; a group and a quoted list don't
#               (swallowed covers -c)
#   remote_tcp  a remote with a list, reconnecting: one warning
#   remote_ws   the same over the websocket remote endpoint
#   secrets     secrets after strays and in strays, hostile strays: messages, the source list
#               and the kismetdb datasources table, all parsed strictly
#   realhelper  the real kismet_cap_pcapfile connecting as a remote
#   metagps     remotes and metagps= (T-420): two remotes connecting at once with one new name
#               share one meta GPS; a remote whose meta GPS can't be created (its UUID taken)
#               is refused with the reason
#
# Usage: test/datasource_definition/run.sh [kismet build dir] [scenario...]
# Needs python3, curl and ss; uses port $DEFLIST_TEST_PORT (2625 by default) and that port plus
# 1000 for remote capture, on 127.0.0.1.  remote_tcp and remote_ws need $FAKECAP, a copy of the
# audit harness's fakecap.py; without it they're skipped.  Work files go under $TMPDIR; set
# KEEP=1 to keep them.  Sanitizer reports in a server's output fail its scenario.

HERE=$(cd "$(dirname "$0")" && pwd)
K=$(cd "${1:-$HERE/../..}" && pwd) || exit 1
shift
PORT=${DEFLIST_TEST_PORT:-2625}
RPORT=$((PORT + 1000))
AUTH=deflisttest:deflisttest
export KISMET_LOCK_ORDER_ABORT=1

port_busy() {
    ss -ltn 2>/dev/null | grep -q "[:.]$1 " || curl -s -o /dev/null "http://127.0.0.1:$1/"
}

for p in $PORT $RPORT; do
    if port_busy $p; then
        echo "port $p is already in use; set DEFLIST_TEST_PORT to a free port"
        exit 1
    fi
done

WORK=$(mktemp -d "${TMPDIR:-/tmp}/deflist-test.XXXXXX") || exit 1
if [ -n "$KEEP" ]; then echo "work dir: $WORK"; else trap 'rm -rf "$WORK"' EXIT; fi

ORDER="rest swallowed config remote_tcp remote_ws secrets realhelper metagps"

# An empty pcap (header only, DLT 105) per name
mkpcap() {
    python3 -I -c 'import struct, sys
open(sys.argv[1], "wb").write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 105))' "$1"
}

start_kismet() {
    local sc=$1; shift
    (cd "$K" && exec ./kismet -f "$K/conf/kismet.conf" --homedir "$WORK/$sc/home" --confdir "$K/conf" \
        --datadir "$K" --no-ncurses --override "$WORK/$sc/override.conf" "$@" \
        > "$WORK/$sc/kismet.log" 2>&1 < /dev/null) &
    KPID=$!

    for i in $(seq 1 120); do
        kill -0 $KPID 2>/dev/null || return 1
        curl -s -f -u $AUTH -o /dev/null "http://127.0.0.1:$PORT/system/status.json" && return 0
        sleep 0.5
    done
    return 1
}

stop_kismet() {
    kill $KPID 2>/dev/null
    wait $KPID 2>/dev/null
}

# Wait until the log holds at least N lines matching a pattern
wait_log() {
    for i in $(seq 1 60); do
        [ "$(grep -c -- "$2" "$WORK/$1/kismet.log")" -ge "$3" ] && return 0
        sleep 0.5
    done
    return 1
}

api_add() {
    python3 -I -c 'import json, sys; print(json.dumps({"definition": sys.argv[1]}))' "$1" > "$WORK/body.json"
    curl -s -u $AUTH -H 'Content-Type: application/json' --data-binary @"$WORK/body.json" -o /dev/null \
        "http://127.0.0.1:$PORT/datasource/add_source.cmd"
}

fetch_json() {
    curl -s -u $AUTH -o "$WORK/$1/messages.json" "http://127.0.0.1:$PORT/messagebus/last-time/0/messages.json"
    curl -s -u $AUTH -o "$WORK/$1/sources.json" "http://127.0.0.1:$PORT/datasource/all_sources.json"
}

# Strict UTF-8 JSON with every string printable, no SECRET anywhere, and the checks of argv[3:]:
#   count:PREFIX:N   messages starting with PREFIX
#   in:TEXT:N        messages holding TEXT
#   has:TEXT         some message holds TEXT
#   defs             every source's definition is present
#   db:DIR           the kismetdb log in DIR: datasources records as above, and no SECRET in its files
check_json() {
    python3 -I - "$WORK/$1" "$@" <<'EOF'
import glob, json, os, sqlite3, sys, unicodedata

d, checks = sys.argv[1], sys.argv[3:]
fail = []

def printable(s):
    return all(c in "\t" or (unicodedata.category(c)[0] != "C" and c not in "  ") for c in s)

def strings(j):
    if isinstance(j, str):
        yield j
    elif isinstance(j, dict):
        for k, v in j.items():
            yield k
            yield from strings(v)
    elif isinstance(j, list):
        for v in j:
            yield from strings(v)

def strict(raw, what):
    try:
        j = json.loads(raw.decode("utf-8", "strict"), parse_constant=lambda c: (_ for _ in ()).throw(ValueError(c)))
    except Exception as e:
        fail.append("%s: not strict JSON (%s)" % (what, e))
        return None
    if not all(printable(s) for s in strings(j)):
        fail.append("%s: unprintable string" % what)
    if "SECRET" in json.dumps(j):
        fail.append("%s: holds a secret" % what)
    return j

def load(name):
    with open(os.path.join(d, name), "rb") as f:
        return strict(f.read(), name)

msgs = [m["kismet.messagebus.message_string"] for m in (load("messages.json") or {}).get("kismet.messagebus.list", [])]
srcs = load("sources.json") or []

for c in checks:
    kind, _, arg = c.partition(":")
    if kind in ("count", "in"):
        text, _, n = arg.rpartition(":")
        got = sum(1 for m in msgs if (m.startswith(text) if kind == "count" else text in m))
        if got != int(n):
            fail.append("%d messages %s [%s], want %s" % (got, "start with" if kind == "count" else "hold", text, n))
    elif kind == "has":
        if not any(arg in m for m in msgs):
            fail.append("no message holds [%s]" % arg)
    elif kind == "defs":
        if not srcs or not all(s.get("kismet.datasource.definition") for s in srcs):
            fail.append("a source has no definition")
    elif kind == "db":
        dbs = glob.glob(os.path.join(arg, "*.kismet"))
        if len(dbs) != 1:
            fail.append("%d kismetdb logs" % len(dbs))
            continue
        for f in glob.glob(dbs[0] + "*"):
            if b"SECRET" in open(f, "rb").read():
                fail.append("%s holds a secret" % os.path.basename(f))
        con = sqlite3.connect("file:%s?mode=ro" % dbs[0], uri=True)
        rows = con.execute("SELECT definition, json FROM datasources").fetchall()
        if not rows:
            fail.append("no kismetdb datasources")
        for defn, blob in rows:
            if not printable(defn):
                fail.append("kismetdb definition unprintable")
            j = strict(blob if isinstance(blob, bytes) else blob.encode(), "kismetdb datasource")
            if j is not None and j.get("kismet.datasource.definition") != defn:
                fail.append("kismetdb definition column and record differ")

print("; ".join(fail))
EOF
}

# Sanitizer and lock order reports in the server output; TSan's thread leaks at shutdown are
# the server's own, not this test's
sanitizer() {
    grep -E "ERROR: AddressSanitizer|ERROR: LeakSanitizer|runtime error:|WARNING: ThreadSanitizer|lock order" \
        "$WORK/$1/kismet.log" | grep -v "ThreadSanitizer: thread leak" | head -1
}

base_conf() {
    printf "httpd.bind_address=127.0.0.1\nhttpd.port=%s\nhttpd.username=deflisttest\nhttpd.password=deflisttest\n" "$PORT"
    printf "kismet.helpers.path=%s\nkismet.remote_capture.listen=127.0.0.1\nkismet.remote_capture.port=%s\n" "$K" "$RPORT"
}

fakecap() {
    local sc=$1; shift
    python3 -I "$FAKECAP" "$@" --set LOG="$WORK/$sc/fakecap.log" >> "$WORK/$sc/fakecap.out" 2>&1 < /dev/null
}

W_LOCAL="on a command line, put the whole definition in single quotes"
W_REMOTE="in the remote capture's --source, put the whole definition in single quotes"

run_scenario() {
    local sc=$1 p="$WORK/$sc"
    mkdir -p "$p/home" "$p/logs"
    { base_conf
      if [ "$sc" = secrets ]; then
          printf "logging.enabled=true\nlogging.types=kismet\nlogging.prefix=%s/logs/\n" "$p"
      else
          printf "logging.enabled=false\n"
      fi
      case "$sc" in
          remote_tcp|remote_ws|realhelper|metagps) printf "kismet.remote_capture.enabled=true\n" ;;
          *) printf "kismet.remote_capture.enabled=false\n" ;;
      esac
      if [ "$sc" = config ]; then
          mkpcap "$p/c1.pcap"; mkpcap "$p/c2.pcap"; mkpcap "$p/c3.pcap"
          printf "kismet.source=%s/c1.pcap:name=c1,type=pcapfile,realtime=false,channels=1,6,11\n" "$p"
          printf "kismet.source=%s/c2.pcap:name=c2,type=pcapfile,realtime=false,channels=\"1,6,11\"\n" "$p"
          printf "kismet.source.cgroup=%s/c3.pcap\nkismet.source.cgroup.type=pcapfile\n" "$p"
          printf "kismet.source.cgroup.realtime=false\nkismet.source.cgroup.channels=1,6,11\n"
      fi; } > "$p/override.conf"

    local args=() checks=()
    case "$sc" in
        swallowed)
            mkpcap "$p/s.pcap"
            args=(-c "$p/s.pcap:name=sw,realtime=false,19,type=pcapfile") ;;
    esac

    if ! start_kismet "$sc" "${args[@]}"; then
        echo "FAIL $sc: Kismet did not start:"; tail -5 "$p/kismet.log"
        stop_kismet; return 1
    fi

    local why=""
    case "$sc" in
        rest)
            mkpcap "$p/r.pcap"
            for i in 1 2 3 4; do api_add "$p/r.pcap:name=r1,type=pcapfile,realtime=false,3,19"; done
            wait_log "$sc" "end of pcapfile reached" 1
            checks=("count:Source 'r1': '3' and '19' after realtime= have no '=' and were ignored; quote a value that holds commas:1"
                    "count:Source 'r1':1"
                    "has:$W_LOCAL" defs) ;;
        swallowed)
            wait_log "$sc" "end of pcapfile reached" 1
            # The warning first, then the probe the missing type= caused
            local w pr
            w=$(grep -n "Source 'sw': '19' after realtime= has no '=', so Kismet read '19,type'" "$p/kismet.log" | head -1 | cut -d: -f1)
            pr=$(grep -n "Probing interface" "$p/kismet.log" | head -1 | cut -d: -f1)
            [ -n "$w" ] && [ -n "$pr" ] && [ "$w" -lt "$pr" ] || why="warning not before the probe (lines ${w:-none} ${pr:-none})"
            checks=("count:Source 'sw':1" "has:and type= was not set") ;;
        config)
            wait_log "$sc" "end of pcapfile reached" 3
            checks=("count:Source 'c1': '6' and '11' after channels= have no '=' and were ignored:1"
                    "count:Source 'c1':1" "count:Source 'c2':0" "count:Source 'cgroup':0"
                    "in:launched successfully:3" defs) ;;
        remote_tcp|remote_ws)
            if [ -z "$FAKECAP" ]; then
                stop_kismet; echo "ok   $sc: skipped, no FAKECAP"; return 0
            fi
            mkpcap "$p/x.pcap"
            # Four connections, each closed a second after its open, as a remote that keeps
            # dropping and reconnecting
            local opens
            for _ in 1 2 3 4; do
                if [ $sc = remote_tcp ]; then
                    fakecap $sc --connect 127.0.0.1:$RPORT --source "rfake0:name=rt,realtime=false,3,19" \
                        --type pcapfile --set EXIT_AFTER=1
                else
                    fakecap $sc --connect 127.0.0.1:$PORT --ws $AUTH --source "rfake0:name=rt,realtime=false,3,19" \
                        --type pcapfile --set EXIT_AFTER=1
                fi
                sleep 1
            done
            opens=$(grep -c " opened rfake0" "$p/fakecap.log" 2>/dev/null)
            [ "${opens:-0}" -ge 4 ] || why="only ${opens:-0} of 4 remote connections opened"
            checks=("in:sent source 'rt':1" "count:Source 'rt':0"
                    "has:sent source 'rt': '3' and '19' after realtime= have no '='" "has:$W_REMOTE") ;;
        secrets)
            mkpcap "$p/a.pcap"; mkpcap "$p/b.pcap"; mkpcap "$p/c.pcap"; mkpcap "$p/d.pcap"
            api_add "$p/a.pcap:name=sa,type=pcapfile,realtime=false,protocols=3,19,key=SECRETX"
            api_add "$p/b.pcap:name=sb,type=pcapfile,realtime=false,password=SECRETA,SECRETB,channel=1"
            api_add "$p/c.pcap:name=sc,type=pcapfile,realtime=false,password=SECRETA,SECRETB"
            api_add "$(printf '%s/d.pcap:name=sd,type=pcapfile,realtime=false,channels=1,\001\033[31m,ls\342\200\250x,inv' "$p")"
            wait_log "$sc" "end of pcapfile reached" 4
            checks=("count:Source 'sa': '19' after protocols=:1" "count:Source 'sb': <not shown> after password=:1"
                    "count:Source 'sc': <not shown> after password=:1"
                    "count:Source 'sd': <not shown>, <not shown> and 'inv' after channels=:1" defs "db:$p/logs") ;;
        realhelper)
            mkpcap "$p/h.pcap"
            "$K/kismet_cap_pcapfile" --connect 127.0.0.1:$RPORT --tcp --source "$p/h.pcap:name=rh,realtime=false,3,19" \
                > "$p/helper.log" 2>&1 < /dev/null &
            local hpid=$!
            wait_log "$sc" "end of pcapfile reached" 2
            sleep 3
            kill $hpid 2>/dev/null; wait $hpid 2>/dev/null
            checks=("in:sent source 'rh':1" "has:sent source 'rh': '3' and '19' after realtime= have no '='") ;;
        metagps)
            if [ -z "$FAKECAP" ]; then
                stop_kismet; echo "ok   $sc: skipped, no FAKECAP"; return 0
            fi
            # Two remotes at once naming one new meta GPS
            local pa pb
            fakecap $sc --connect 127.0.0.1:$RPORT --source "rpa0:name=rpa,uuid=AAAAAAAA-0000-0000-0000-000000000421,metagps=mpair" \
                --type pcapfile --set EXIT_AFTER=4 &
            pa=$!
            fakecap $sc --connect 127.0.0.1:$RPORT --source "rpb0:name=rpb,uuid=AAAAAAAA-0000-0000-0000-000000000422,metagps=mpair" \
                --type pcapfile --set EXIT_AFTER=4 &
            pb=$!
            for i in $(seq 1 20); do
                local opened
                opened=$(grep -c ' opened rp' "$p/fakecap.log" 2>/dev/null)
                [ "${opened:-0}" -ge 2 ] && break
                sleep 0.2
            done
            sleep 1
            curl -s -u $AUTH -o "$p/gps.json" "http://127.0.0.1:$PORT/gps/all_gps.json"
            curl -s -u $AUTH -o "$p/sources-pair.json" "http://127.0.0.1:$PORT/datasource/all_sources.json"
            wait $pa $pb

            # The UUID a meta GPS named mdup gets, held by another GPS
            curl -s -u $AUTH -H 'Content-Type: application/json' --data-binary '{"definition": "meta:name=mdup"}' \
                -o /dev/null "http://127.0.0.1:$PORT/gps/add_gps.cmd"
            local mu
            mu=$(curl -s -u $AUTH "http://127.0.0.1:$PORT/gps/all_gps.json" | python3 -I -c 'import json, sys
print("".join(g["kismet.gps.uuid"] for g in json.load(sys.stdin) if g["kismet.gps.name"] == "mdup"))')
            curl -s -u $AUTH -o /dev/null "http://127.0.0.1:$PORT/gps/by-uuid/$mu/remove_gps.cmd"
            curl -s -u $AUTH -H 'Content-Type: application/json' \
                --data-binary "{\"definition\": \"meta:name=mdupholder,uuid=$mu\"}" \
                -o /dev/null "http://127.0.0.1:$PORT/gps/add_gps.cmd"
            fakecap $sc --connect 127.0.0.1:$RPORT --source "rdup0:name=rdup,uuid=AAAAAAAA-0000-0000-0000-000000000423,metagps=mdup" \
                --type pcapfile --set EXIT_AFTER=2
            curl -s -u $AUTH -o "$p/gps-dup.json" "http://127.0.0.1:$PORT/gps/all_gps.json"

            [ -n "$mu" ] || why="no meta GPS mdup to take the UUID of"
            local bad
            bad=$(python3 -I - "$p" 2>&1 <<'EOF'
import json, os, sys

d = sys.argv[1]
fail = []

def load(name):
    with open(os.path.join(d, name), "rb") as f:
        return json.loads(f.read().decode("utf-8", "strict"))

srcs = {s.get("kismet.datasource.name"): s for s in load("sources-pair.json")}
pair = [g["kismet.gps.name"] for g in load("gps.json") if g["kismet.gps.name"].startswith("mpair")]
dup = [g["kismet.gps.name"] for g in load("gps-dup.json")]

for n in ("rpa", "rpb"):
    s = srcs.get(n)
    if s is None or not s.get("kismet.datasource.running") or s.get("kismet.datasource.error"):
        fail.append("remote %s not running" % n)
if pair != ["mpair"]:
    fail.append("meta GPSes %s for the pair, want one mpair" % pair)
if "mdup" in dup:
    fail.append("a meta GPS mdup was created over a taken UUID")
print("; ".join(fail))
EOF
) || bad="metagps checks failed: ${bad:-no output}"
            [ -n "$bad" ] && why="${why:+$why; }$bad"
            checks=("has:sent a source definition Kismet refuses: metagps= GPS 'mdup' could not be created") ;;
    esac

    fetch_json "$sc"
    stop_kismet
    grep -q SECRET "$p/kismet.log" && why="${why:+$why; }a secret in the server output"

    local bad
    bad=$(check_json "$sc" "${checks[@]}" 2>&1) || bad="checks failed: ${bad:-no output}"
    [ -n "$bad" ] && why="${why:+$why; }$bad"
    local s
    s=$(sanitizer "$sc")
    [ -n "$s" ] && why="${why:+$why; }$s"

    if [ -n "$why" ]; then
        echo "FAIL $sc: $why"
        return 1
    fi

    echo "ok   $sc: $(grep -c "have no '='\|has no '='\|empty option" "$p/kismet.log") warning line(s)"
}

fail=0
for sc in ${@:-$ORDER}; do
    run_scenario "$sc" || fail=1
done
exit $fail
