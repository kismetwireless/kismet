#!/bin/bash
# Sends malformed, overlong, valid-but-unknown and valid path parameters to every web route
# that takes one (test/httpd_route/routes.inc) and checks the reply: a malformed value is a
# 4xx, never a 500; the body never contains the value, an exception's text or a C++ type
# name; and the Content-Type matches the body (text/plain for an error message).  Also checks
# the datasource routes against an unknown UUID (404) and a source already in the asked-for
# state (409), and the class and packet filter routes against a bad MAC, a wrong-shape body, a
# list with one bad entry and a bad phy name (400).  Refusals before a route runs send a status
# too: a websocket handler's error, oversized headers (431, also in a burst) and a body over the
# limit (413, also for 2 MB bodies sent whole, chunked or with a Content-Length), and requests
# the HTTP parser can't read (a fixed-text 400 that never echoes the request, also in a burst
# and as the second request on a connection; a request cut off or stalled mid-headers gets no
# reply).  The by-bssid and legacy UI pcapng download URLs answer.
#
# Usage: test/httpd_param_errors/run.sh [kismet build dir]
# SURVEY=1 also prints one line per request: route, value, status, Content-Type, body size.
# Needs python3, curl and ss; uses port $HTTPD_PARAM_TEST_PORT (2741 by default) on
# 127.0.0.1, and no remote capture port.  A kismetdb log in the work dir registers the
# kismetdb filter routes.

HERE=$(cd "$(dirname "$0")" && pwd)
K=$(cd "${1:-$HERE/../..}" && pwd) || exit 1
PORT=${HTTPD_PARAM_TEST_PORT:-2741}
URL=http://127.0.0.1:$PORT
AUTH=paramtest:paramtest
ROUTES=$K/test/httpd_route/routes.inc
BSSID=02:00:00:00:4e:01

for b in kismet kismet_cap_pcapfile; do
    [ -x "$K/$b" ] || { echo "FAIL $K/$b not built"; exit 1; }
done
[ -f "$ROUTES" ] || { echo "FAIL no $ROUTES"; exit 1; }

if ss -ltn 2>/dev/null | grep -q "[:.]$PORT " || curl -s -o /dev/null -m 2 "$URL/"; then
    echo "FAIL: port $PORT is already in use; set HTTPD_PARAM_TEST_PORT to a free port"
    exit 1
fi

WORK=$(mktemp -d "${TMPDIR:-/tmp}/param-test.XXXXXX") || { echo "FAIL: mktemp"; exit 1; }
if [ -n "$KEEP" ]; then echo "work dir: $WORK"; else trap 'rm -rf "$WORK"' EXIT; fi

# One beacon from a locally administered BSSID, so there is a device with a valid key
python3 -I - "$WORK/beacon.pcap" "$BSSID" <<'EOF' || { echo "FAIL: no pcap"; exit 1; }
import struct, sys
mac = bytes(int(x, 16) for x in sys.argv[2].split(":"))
frame = (b"\x80\x00\x00\x00" + b"\xff" * 6 + mac + mac + b"\x00\x00" + b"\x00" * 8 + b"\x64\x00\x01\x04" +
         b"\x00\x05param" + b"\x01\x04\x82\x84\x8b\x96" + b"\x03\x01\x06")
with open(sys.argv[1], "wb") as f:
    f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 105))
    for i in range(3):
        f.write(struct.pack("<IIII", 1700000000 + i, 0, len(frame), len(frame)) + frame)
EOF

mkdir -p "$WORK/home" "$WORK/logs"
printf "httpd.bind_address=127.0.0.1\nhttpd.port=%s\nkismet.remote_capture.enabled=false\nkismet.helpers.path=%s\n" \
    "$PORT" "$K" > "$WORK/override.conf"
printf "logging.enabled=true\nlogging.types=kismet\nlogging.prefix=%s\nlogging.title=paramtest\n" \
    "$WORK/logs" >> "$WORK/override.conf"

(cd "$K" && KISMET_LOCK_ORDER_ABORT=1 exec ./kismet -f "$K/conf/kismet.conf" --homedir "$WORK/home" \
    --confdir "$K/conf" --datadir "$K" --no-ncurses --override "$WORK/override.conf" \
    -c "$WORK/beacon.pcap:type=pcapfile,realtime=false" > "$WORK/kismet.log" 2>&1 < /dev/null) &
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
curl -s -o /dev/null -X POST -H 'Content-Type: application/x-www-form-urlencoded' \
    --data 'username=paramtest&password=paramtest' "$URL/session/set_password"
[ "$(curl -s -o /dev/null -w '%{http_code}' -u $AUTH "$URL/session/check_login")" = 200 ] || {
    echo "FAIL: could not set the login"; stop; exit 1; }

key=
for i in $(seq 1 40); do
    curl -s -u $AUTH -o "$WORK/devices.json" "$URL/devices/last-time/0/devices.json"
    key=$(python3 -I - "$WORK/devices.json" "$BSSID" <<'EOF'
import json, sys
for d in json.load(open(sys.argv[1])):
    if d.get("kismet.device.base.macaddr", "").lower() == sys.argv[2]:
        print(d["kismet.device.base.key"])
EOF
)
    [ -n "$key" ] && break
    sleep 0.5
done
[ -n "$key" ] || { echo "FAIL: no device for $BSSID"; stop; exit 1; }

# Same phy, another MAC: well-formed, but no such device
unknown_key=${key%_*}_0000FFFFFFFFFFFF
[ "$unknown_key" != "$key" ] || unknown_key=${key%_*}_0000EEEEEEEEEEEE

long=$(printf 'Q%.0s' $(seq 1 4000))

# req LABEL NEEDLE [curl args...] URL: fetch into $WORK/body and $WORK/hdr; sets st, ct
req() {
    local label=$1 needle=$2
    shift 2
    : > "$WORK/hdr"
    : > "$WORK/body"
    st=$(curl -s -m 5 -u $AUTH -D "$WORK/hdr" -o "$WORK/body" -w '%{http_code}' "$@")
    ct=$(tr -d '\r' < "$WORK/hdr" | sed -n 's/^[Cc]ontent-[Tt]ype: *//p' | tail -1)
    [ -n "$SURVEY" ] && printf "survey %s | %s | %s | %s | %s\n" "$label" "${needle:0:24}" "$st" "$ct" "$(wc -c < "$WORK/body" | tr -d ' ')"
}

# body_ok LABEL NEEDLE: the body doesn't echo the value or an exception, and Content-Type
# matches it
body_ok() {
    local label=$1 needle=$2
    # A route this configuration doesn't register; the page names the escaped path
    if [ "$st" = 404 ] && [[ "$ct" == text/html* ]] && grep -qF 'Could not find <code>' "$WORK/body"; then
        echo "skip $label: no such route here"; return
    fi
    if [ -n "$needle" ] && grep -qF -- "${needle:0:64}" "$WORK/body"; then
        echo "FAIL $label: the reply echoes the value"; fail=1; return
    fi
    if grep -qE 'unable to parse|device_key|10device|St[0-9]|N[0-9][a-z_]+[0-9]' "$WORK/body"; then
        echo "FAIL $label: the reply has exception text: $(head -c 120 "$WORK/body" | tr -cd '[:print:]')"; fail=1; return
    fi
    [ -s "$WORK/body" ] || return 0
    if python3 -I -c 'import json,sys; json.load(open(sys.argv[1]))' "$WORK/body" 2>/dev/null; then
        case "$ct" in application/json*) ;; *)
            echo "FAIL $label: JSON body sent as '$ct'"; fail=1 ;;
        esac
    elif [ "$st" -ge 400 ]; then
        case "$ct" in text/plain*) ;; text/html*) grep -q '^<html>' "$WORK/body" || {
                echo "FAIL $label: text sent as '$ct'"; fail=1; } ;; *)
            echo "FAIL $label: error text sent as '$ct': $(head -c 80 "$WORK/body" | tr -cd '[:print:]')"; fail=1 ;;
        esac
    fi
}

# expect LABEL WANT NEEDLE [curl args...] URL: WANT is a status or a class like 4xx
expect() {
    local label=$1 want=$2 needle=$3
    shift 3
    req "$label" "$needle" "$@"
    case "$want" in
        4xx) [[ "$st" =~ ^4[0-9][0-9]$ ]] ;;
        *)   [ "$st" = "$want" ] ;;
    esac
    if [ $? != 0 ]; then
        echo "FAIL $label: wanted $want, got $st: $(head -c 120 "$WORK/body" | tr -cd '[:print:]')"; fail=1
    else
        echo "ok   $label ($st)"
    fi
    body_ok "$label" "$needle"
}

expect "device by valid key" 200 "" "$URL/devices/by-key/$key/device.json"
expect "device by unknown key" 404 "$unknown_key" "$URL/devices/by-key/$unknown_key/device.json"
expect "device by short bad key" 400 "zzz" "$URL/devices/by-key/zzz/device.json"
expect "device by 4000-byte key" 400 "$long" "$URL/devices/by-key/$long/device.json"
expect "device by bad key, prettyjson" 400 "zzz" "$URL/devices/by-key/zzz/device.prettyjson"
expect "set_name by bad key" 400 "zzz" -X POST --data-urlencode 'json={"username":"x"}' \
    "$URL/devices/by-key/zzz/set_name.cmd"
expect "set_name by unknown key" 404 "$unknown_key" -X POST --data-urlencode 'json={"username":"x"}' \
    "$URL/devices/by-key/$unknown_key/set_name.cmd"
expect "pcap by bad key" 400 "zzz" "$URL/devices/pcap/by-key/zzz/packets.pcapng"
expect "devices by bad mac" 400 "kq7bad" "$URL/devices/by-mac/kq7bad/devices.json"
expect "devices by valid mac" 200 "" "$URL/devices/by-mac/$BSSID/devices.json"
expect "last-time bad timestamp" 400 "kq7bad" "$URL/devices/last-time/kq7bad/devices.json"
expect "messages bad timestamp" 400 "kq7bad" "$URL/messagebus/last-time/kq7bad/messages.json"
expect "stream by bad id" 400 "kq7bad" "$URL/streams/by-id/kq7bad/stream_info.json"
expect "stream by unknown id" 404 "" "$URL/streams/by-id/987654/stream_info.json"
expect "datasource by bad uuid" 400 "kq7bad" "$URL/datasource/by-uuid/kq7bad/source.json"
expect "gps by bad uuid" 400 "kq7bad" "$URL/gps/by-uuid/kq7bad/location.json"
expect "gps by unknown uuid" 404 "" "$URL/gps/by-uuid/5fe308bd-0000-0000-0000-00000000c0de/location.json"
expect "ssid by bad hash" 400 "kq7bad" "$URL/phy/phy80211/ssids/by-hash/kq7bad/ssid.json"
expect "ssid by unknown hash" 404 "" "$URL/phy/phy80211/ssids/by-hash/12345/ssid.json"
expect "alert by bad id" 400 "kq7bad" "$URL/alerts/by-id/kq7bad/alert.json"
expect "dot11 clients-of bad key" 400 "zzz" "$URL/phy/phy80211/clients-of/zzz/clients.json"
expect "btle related bad key" 400 "zzz" "$URL/phy/btle/related-of/zzz/devices.json"
expect "ethernet by bad ip" 400 "kq7bad" "$URL/phy/ethernet/by-ip/kq7bad/devices.json"
expect "log class unknown" 404 "kq7bad" "$URL/logging/by-class/kq7bad/start.cmd"
expect "alert mac type unknown" 4xx "kq7bad" "$URL/devices/alerts/mac/kq7bad/macs.json"
expect "packet filter, unknown block" 400 "kq7bad" -X POST \
    --data-urlencode 'json={"filter":{"02:00:00:00:4e:02":true}}' \
    "$URL/filters/packet/dot11_content/IEEE802.11/kq7bad/set_filter.cmd"
expect "packet filter, bad MAC" 400 "kq7mac" -X POST --data-urlencode 'json={"filter":{"kq7mac":true}}' \
    "$URL/filters/packet/dot11_content/IEEE802.11/source/set_filter.cmd"
expect "packet filter, valid" 200 "" -X POST --data-urlencode 'json={"filter":{"02:00:00:00:4e:02":false}}' \
    "$URL/filters/packet/dot11_content/IEEE802.11/source/set_filter.cmd"
expect "a query parameter that isn't a number" 400 "kq7bad" \
    "$URL/devices/views/all/devices.json?page=kq7bad&length=10"

# expect_plain LABEL WANT NEEDLE [curl args...] URL: as expect, and the reply is one short
# text/plain line
expect_plain() {
    expect "$@"
    case "$ct" in text/plain*) ;; *) echo "FAIL $1: sent as '$ct'"; fail=1 ;; esac
    [ "$(wc -c < "$WORK/body" | tr -d ' ')" -le 128 ] || { echo "FAIL $1: reply is not a short line"; fail=1; }
}

# The pcapfile source, running (the helper stays up after the end of the file)
src_uuid=
for i in $(seq 1 40); do
    curl -s -u $AUTH -o "$WORK/sources.json" "$URL/datasource/all_sources.json"
    src_uuid=$(python3 -I - "$WORK/sources.json" <<'EOF'
import json, sys
for s in json.load(open(sys.argv[1])):
    if s.get("kismet.datasource.running") == 1:
        print(s["kismet.datasource.uuid"])
EOF
)
    [ -n "$src_uuid" ] && break
    sleep 0.5
done
[ -n "$src_uuid" ] || { echo "FAIL: no running source"; stop; exit 1; }

unknown_uuid=5fe308bd-0000-0000-0000-00000000beef
[ "$unknown_uuid" != "$(tr 'A-F' 'a-f' <<< "$src_uuid")" ] || { echo "FAIL: the source has the test's unknown UUID"; stop; exit 1; }

expect_plain "source by unknown uuid" 404 "$unknown_uuid" "$URL/datasource/by-uuid/$unknown_uuid/source.json"
expect_plain "pcap by unknown uuid" 404 "$unknown_uuid" "$URL/datasource/pcap/by-uuid/$unknown_uuid/packets.pcapng"
for c in set_channel set_hop close_source disable_source open_source update_definition pause_source resume_source; do
    expect_plain "$c by unknown uuid" 404 "$unknown_uuid" -X POST --data-urlencode 'json={"channel":"6","options":{"x":"1"}}' \
        "$URL/datasource/by-uuid/$unknown_uuid/$c.cmd"
done

expect "source by valid uuid" 200 "" "$URL/datasource/by-uuid/$src_uuid/source.json"
expect_plain "open a running source" 409 "$src_uuid" -X POST --data-urlencode 'json={}' \
    "$URL/datasource/by-uuid/$src_uuid/open_source.cmd"
[ "$(cat "$WORK/body")" = "ERROR: Source already running" ] || {
    echo "FAIL open a running source: text '$(head -c 80 "$WORK/body" | tr -cd '[:print:]')'"; fail=1; }

# A websocket handler that refuses before the upgrade: never a 500, never the value, and a
# reply is the shared bad-value text (the exact 400s are checked below)
for ws in adsb_raw ais_raw; do
    # curl leaves the file alone on an empty reply
    : > "$WORK/body"
    : > "$WORK/hdr"
    req "$ws by bad uuid" "kq7bad" --http0.9 --http1.1 -H 'Connection: Upgrade' -H 'Upgrade: websocket' \
        -H 'Sec-WebSocket-Version: 13' -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' \
        "$URL/datasource/by-uuid/kq7bad/$ws.ws"
    if [ "$st" = 500 ] || { [ -s "$WORK/body" ] && ! grep -qF 'ERROR: Invalid value in request' "$WORK/body"; }; then
        echo "FAIL $ws by bad uuid: $st: $(head -c 120 "$WORK/body" | tr -cd '[:print:]')"; fail=1
    else
        echo "ok   $ws by bad uuid ($st)"
    fi
    body_ok "$ws by bad uuid" "kq7bad"
done
expect_plain "resume a running source" 409 "$src_uuid" -X POST --data-urlencode 'json={}' \
    "$URL/datasource/by-uuid/$src_uuid/resume_source.cmd"
expect "pause a running source" 200 "" -X POST --data-urlencode 'json={}' \
    "$URL/datasource/by-uuid/$src_uuid/pause_source.cmd"
expect_plain "pause a paused source" 409 "$src_uuid" -X POST --data-urlencode 'json={}' \
    "$URL/datasource/by-uuid/$src_uuid/pause_source.cmd"
expect "resume a paused source" 200 "" -X POST --data-urlencode 'json={}' \
    "$URL/datasource/by-uuid/$src_uuid/resume_source.cmd"
expect_plain "resume a resumed source" 409 "$src_uuid" -X POST --data-urlencode 'json={}' \
    "$URL/datasource/by-uuid/$src_uuid/resume_source.cmd"

expect_plain "adsb proxy, invalid uuid" 400 "kq7bad" -X POST --data-urlencode 'json={"uuid":"kq7bad"}' \
    "$URL/phy/ADSB/proxy/create.cmd"
expect_plain "adsb proxy, uuid in use" 409 "$src_uuid" -X POST --data-urlencode "json={\"uuid\":\"$src_uuid\"}" \
    "$URL/phy/ADSB/proxy/create.cmd"

cf=$URL/filters/class/kismetdb_devices
expect_plain "class filter, bad MAC" 400 "kq7mac" -X POST --data-urlencode 'json={"filter":{"kq7mac":true}}' \
    "$cf/IEEE802.11/set_filter.cmd"
expect_plain "class filter remove, bad MAC" 400 "kq7mac" -X POST --data-urlencode 'json={"filter":["kq7mac"]}' \
    "$cf/IEEE802.11/remove_filter.cmd"
expect_plain "class filter, value not a bool" 400 "kq7val" -X POST \
    --data-urlencode 'json={"filter":{"02:00:00:00:4e:02":"kq7val"}}' "$cf/IEEE802.11/set_filter.cmd"
expect_plain "class filter default, no value" 400 "" -X POST --data-urlencode 'json={}' "$cf/set_default.cmd"
expect "class filter, valid" 200 "" -X POST --data-urlencode 'json={"filter":{"02:00:00:00:4e:02":false}}' \
    "$cf/IEEE802.11/set_filter.cmd"
expect "class filter remove, valid" 200 "" -X POST --data-urlencode 'json={"filter":["02:00:00:00:4e:02"]}' \
    "$cf/IEEE802.11/remove_filter.cmd"

# Wrong-shape bodies, lists with one bad entry and bad phy names on every filter's set and
# remove routes: a 400 (the read-back that nothing changed is in test/filter_readback)
for fp in "$cf/IEEE802.11" "$URL/filters/packet/kismetdb_packets/IEEE802.11/source" \
        "$URL/filters/packet/dot11_content/IEEE802.11/network"; do
    for b in '{"filter":"kq7str"}' '{"filter":5}' '{"filter":["02:00:00:00:4e:02"]}' '{"filtre":{}}' '[1,2]' \
            '{"filter":{"02:00:00:00:4e:10":true,"kq7mac":true}}' \
            '{"filter":{"02:00:00:00:4e:11":true,"02:00:00:00:4e:12":"kq7val"}}'; do
        expect_plain "filter set ${fp#$URL/filters/} $b" 400 "kq7" -X POST --data-urlencode "json=$b" \
            "$fp/set_filter.cmd"
    done
    for b in '{"filter":"kq7str"}' '{"filter":5}' '{"filter":{"02:00:00:00:4e:02":true}}' '{"filtre":[]}' '[1,2]' \
            '{"filter":["02:00:00:00:4e:13","kq7mac"]}' '{"filter":["02:00:00:00:4e:13",5]}'; do
        expect_plain "filter remove ${fp#$URL/filters/} $b" 400 "kq7" -X POST --data-urlencode "json=$b" \
            "$fp/remove_filter.cmd"
    done
done
# Route parameters aren't percent-decoded, so the encoded name arrives with its '%'
for phy in 'kq7%2F..%2Fx' "kq7$(printf 'p%.0s' $(seq 1 62))"; do
    expect_plain "class filter, bad phy name ${phy:0:12}" 400 "kq7" -X POST \
        --data-urlencode 'json={"filter":{"02:00:00:00:4e:02":true}}' "$cf/$phy/set_filter.cmd"
    expect_plain "packet filter, bad phy name ${phy:0:12}" 400 "kq7" -X POST \
        --data-urlencode 'json={"filter":["02:00:00:00:4e:02"]}' \
        "$URL/filters/packet/kismetdb_packets/$phy/source/remove_filter.cmd"
done
expect_plain "kismetdb packet filter, bad MAC" 400 "kq7mac" -X POST --data-urlencode 'json={"filter":{"kq7mac":true}}' \
    "$URL/filters/packet/kismetdb_packets/IEEE802.11/source/set_filter.cmd"
expect_plain "packet filter default, no value" 400 "" -X POST --data-urlencode 'json={}' \
    "$URL/filters/packet/kismetdb_packets/set_default.cmd"

# A stream that never ends: only the status line matters
stream_status() {
    curl -s -m 3 -u $AUTH -D "$WORK/hdr" -o /dev/null -w '%{http_code}' "$1"
}

st=$(stream_status "$URL/phy/phy80211/pcap/by-bssid/$BSSID/packets.pcapng")
if [ "$st" = 200 ]; then
    echo "ok   by-bssid packets.pcapng ($st)"
else
    echo "FAIL by-bssid packets.pcapng: wanted 200, got $st"; fail=1
fi

# The legacy UI's download link, as the page writes it
legacy_pcap=$(sed -nE 's/.*location\.href = (local_uri_prefix \+ )?"([^"]*\.pcapng)".*/\2/p' \
    "$K/http_data/legacy/js/kismet.ui.base.js" | head -1)
st=$(stream_status "$URL/legacy/$legacy_pcap")
if [ -n "$legacy_pcap" ] && [ "$st" = 200 ]; then
    echo "ok   legacy pcapng link ($st)"
else
    echo "FAIL legacy pcapng link '$legacy_pcap': wanted 200, got $st"; fail=1
fi

ws_hdrs="-H Connection:Upgrade -H Upgrade:websocket -H Sec-WebSocket-Version:13 -H Sec-WebSocket-Key:dGhlIHNhbXBsZSBub25jZQ=="
# shellcheck disable=SC2086
expect_plain "websocket, invalid uuid" 400 "kq7bad" --http1.1 $ws_hdrs "$URL/datasource/by-uuid/kq7bad/adsb_raw.ws"
# shellcheck disable=SC2086
expect_plain "ais websocket, invalid uuid" 400 "kq7bad" --http1.1 $ws_hdrs "$URL/datasource/by-uuid/kq7bad/ais_raw.ws"

# Beast's header limit is 8 KB
pad=$(printf 'h%.0s' $(seq 1 9000))
expect "9 KB of headers" 431 "" -H "X-Pad: $pad" "$URL/system/status.json"

# Over the 100 KB default body limit, sent chunked so there is no Content-Length to refuse first
python3 -I -c 'import sys; sys.stdout.write("json=" + "x" * 120000)' > "$WORK/big.txt"
expect "chunked body over the limit" 413 "" -X POST -H 'Transfer-Encoding: chunked' \
    -H 'Content-Type: application/x-www-form-urlencoded' --data-binary @"$WORK/big.txt" \
    "$URL/devices/by-key/$key/set_name.cmd"

# 2 MB bodies, far past what the server reads before it refuses them: the client still gets
# the 413 rather than a reset.  No Expect: 100-continue, so the whole body is on its way.
python3 -I -c 'import sys; sys.stdout.write("json=" + "x" * 2000000)' > "$WORK/huge.txt"
n_huge=10
for mode in chunked length; do
    huge_pids=
    for i in $(seq 1 $n_huge); do
        if [ $mode = chunked ]; then te="Transfer-Encoding: chunked"; else te="X-Length: yes"; fi
        curl -s -m 10 -u $AUTH -o /dev/null -w '%{http_code}\n' -X POST -H 'Expect:' -H "$te" \
            -H 'Content-Type: application/x-www-form-urlencoded' --data-binary @"$WORK/huge.txt" \
            "$URL/devices/by-key/$key/set_name.cmd" > "$WORK/huge.$mode.$i" &
        huge_pids="$huge_pids $!"
    done
    # shellcheck disable=SC2086
    wait $huge_pids
    n_413=$(cat "$WORK"/huge.$mode.* | grep -c '^413$')
    if [ "$n_413" = $n_huge ]; then
        echo "ok   2 MB $mode body, $n_huge at once (413 x $n_413)"
    else
        echo "FAIL 2 MB $mode body: $n_413 of $n_huge got 413: $(sort "$WORK"/huge.$mode.* | uniq -c | tr -s ' \n' ' ')"; fail=1
    fi
done

# A burst of oversized headers: each one refused, and the server keeps serving
n_burst=40
burst_pids=
for i in $(seq 1 $n_burst); do
    curl -s -m 10 -u $AUTH -o /dev/null -w '%{http_code}\n' -H "X-Pad: $pad" "$URL/system/status.json" \
        > "$WORK/burst.$i" &
    burst_pids="$burst_pids $!"
done
# shellcheck disable=SC2086
wait $burst_pids
n_431=$(cat "$WORK"/burst.* | grep -c '^431$')
if [ "$n_431" = $n_burst ]; then
    echo "ok   burst of $n_burst oversized headers (431 x $n_431)"
else
    echo "FAIL burst of oversized headers: $n_431 of $n_burst got 431: $(sort "$WORK"/burst.* | uniq -c | tr -s ' \n' ' ')"; fail=1
fi
expect "after the burst" 200 "" "$URL/system/status.json"

# Requests the HTTP parser can't read: each gets the fixed 400, with none of the request in
# it; a burst of them too; a request cut off or stalled mid-headers is closed with no reply
python3 -I - "$PORT" "$AUTH" <<'EOF' || fail=1
import base64, re, socket, sys, threading, time

port = int(sys.argv[1])
auth = "Basic " + base64.b64encode(sys.argv[2].encode()).decode()
MARK = b"kq7mark"
BODY = (b"<html><head><title>400 Bad request</title></head><body><h1>400 Bad request</h1><br>"
        b"<p>The server could not read the request.</p></body></html>\n")
fails = 0

def report(ok, label, detail=""):
    global fails
    if ok:
        print("ok   malformed: %s" % label)
    else:
        print("FAIL malformed: %s: %s" % (label, detail))
        fails += 1

def exchange(data, timeout=5, shut=False, wait=0):
    s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    got = b""
    try:
        s.sendall(data)
        if shut:
            s.shutdown(socket.SHUT_WR)
        if wait:
            time.sleep(wait)
        while True:
            d = s.recv(65536)
            if not d:
                break
            got += d
    except (socket.timeout, ConnectionResetError):
        pass
    finally:
        s.close()
    return got

def parse(reply):
    head, sep, body = reply.partition(b"\r\n\r\n")
    if not sep:
        return None
    lines = head.split(b"\r\n")
    hdrs = {}
    for l in lines[1:]:
        k, _, v = l.partition(b":")
        hdrs[k.strip().lower()] = v.strip()
    return lines[0], hdrs, body

def check_400(label, req, version=b"HTTP/1.1"):
    reply = exchange(req)
    p = parse(reply)
    if p is None:
        report(False, label, "no reply (%d bytes)" % len(reply))
        return
    status, hdrs, body = p
    problems = []
    if status != version + b" 400 Bad Request":
        problems.append("status %r" % status[:64])
    if hdrs.get(b"connection", b"").lower() != b"close":
        problems.append("no Connection: close")
    if not hdrs.get(b"content-type", b"").startswith(b"text/html"):
        problems.append("Content-Type %r" % hdrs.get(b"content-type", b"")[:64])
    if hdrs.get(b"content-length") != str(len(BODY)).encode():
        problems.append("Content-Length %r" % hdrs.get(b"content-length"))
    if body != BODY:
        problems.append("body %r" % body[:80])
    if MARK in reply:
        problems.append("the reply echoes the request")
    try:
        reply.decode("ascii", "strict")
    except UnicodeDecodeError:
        problems.append("non-ASCII reply")
    report(not problems, label, "; ".join(problems))

H = b"Host: 127.0.0.1\r\nX-Mark: " + MARK + b"\r\n"
cases = [
    ("bad method", b"G\x01T /" + MARK + b" HTTP/1.1\r\n" + H + b"\r\n"),
    ("bad target", b"GET /" + MARK + b"\x01 HTTP/1.1\r\n" + H + b"\r\n"),
    ("bad version", b"GET /" + MARK + b" HTTP/9\r\n" + H + b"\r\n"),
    ("bad field name", b"GET / HTTP/1.1\r\n" + H + b"Bad@" + MARK + b"\x01: v\r\n\r\n"),
    ("control char in a field value", b"GET / HTTP/1.1\r\n" + H + b"X-Val: " + MARK + b"\x01\r\n\r\n"),
    ("bare LF line endings", b"GET /" + MARK + b" HTTP/1.1\nHost: 127.0.0.1\n\n"),
    ("bad Content-Length", b"POST /system/status.json HTTP/1.1\r\n" + H + b"Content-Length: " + MARK + b"\r\n\r\n"),
    ("two different Content-Lengths", b"POST /system/status.json HTTP/1.1\r\n" + H +
        b"Content-Length: 1\r\nContent-Length: 2\r\n\r\nxx"),
    ("bad Transfer-Encoding", b"POST /system/status.json HTTP/1.1\r\n" + H +
        b"Transfer-Encoding: chunked, " + MARK + b"\r\n\r\n"),
    ("bad chunk size", b"POST /system/status.json HTTP/1.1\r\n" + H +
        b"Transfer-Encoding: chunked\r\n\r\n" + MARK + b"\r\n"),
    ("bad chunk with a login", b"POST /devices/last-time/0/devices.json HTTP/1.1\r\n" + H +
        b"Authorization: " + auth.encode() + b"\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nabcd\r\nzz" + MARK + b"\r\n"),
]
for label, req in cases:
    check_400(label, req)

check_400("HTTP/1.0 request with a bad field value", b"GET / HTTP/1.0\r\nX-Val: " + MARK + b"\x01\r\n\r\n",
          version=b"HTTP/1.0")

# A good request, then a malformed one on the same connection
reply = exchange(b"GET /session/check_setup_ok HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
                 b"G\x01T /" + MARK + b" HTTP/1.1\r\n" + H + b"\r\n")
codes = re.findall(rb"(?:^|\r\n)HTTP/1\.1 (\d{3}) ", reply)
report(codes == [b"200", b"400"] and reply.endswith(BODY) and MARK not in reply,
       "keep-alive second request malformed", "codes %r" % codes)

# A burst, all answered
results = []
def one(i):
    r = exchange(cases[i % len(cases)][1], timeout=10)
    p = parse(r)
    results.append(p is not None and p[0] == b"HTTP/1.1 400 Bad Request" and p[2] == BODY)
threads = [threading.Thread(target=one, args=(i,)) for i in range(40)]
for t in threads:
    t.start()
for t in threads:
    t.join()
report(results.count(True) == 40, "burst of 40 malformed requests", "%d of 40 answered 400" % results.count(True))

# Cut off mid-headers, then closed: partial_message, no reply
r = exchange(b"GET /" + MARK + b" HTTP/1.1\r\nHo", shut=True)
report(r == b"", "request cut off, then closed", "%d bytes: %r" % (len(r), r[:64]))

# Stalled mid-headers past the 10 s first-request timeout: no reply
t0 = time.monotonic()
r = exchange(b"GET /" + MARK + b" HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Sta", timeout=20)
dt = time.monotonic() - t0
report(r == b"" and 8 <= dt < 19, "headers stalled past the timeout", "%d bytes after %.1f s: %r" % (len(r), dt, r[:64]))

sys.exit(1 if fails else 0)
EOF
expect "after the malformed requests" 200 "" "$URL/system/status.json"

# Every parameterized route, with a short and an overlong malformed value: never a 500,
# never the value echoed
while read -r kind route exts; do
    # Overlong values come to 4000 bytes in all, inside the server's 8 KB header limit
    nparam=$(grep -o ':[a-z]*' <<< "$route" | wc -l)
    for v in kq7bad "${long:0:$((4000 / nparam))}"; do
        path=$(sed -E "s#:[a-z]+#$v#g" <<< "$route")
        body='json={}'
        case "$route" in
            */set_filter) body='json={"filter":{"02:00:00:00:4e:02":true}}' ;;
            */remove_filter) body='json={"filter":["02:00:00:00:4e:02"]}' ;;
        esac
        label="sweep ${route} ${v:0:8}"
        if [ "$kind" = websocket ]; then
            req "$label" "$v" --http1.1 -H 'Connection: Upgrade' -H 'Upgrade: websocket' \
                -H 'Sec-WebSocket-Version: 13' -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' "$URL$path.ws"
        else
            ext=${exts%%|*}
            [ -n "$ext" ] || ext=json
            # A command route may take GET only
            if [ "$ext" = cmd ]; then
                req "$label" "$v" -X POST --data-urlencode "$body" "$URL$path.$ext"
                [ "$st" = 405 ] && req "$label" "$v" "$URL$path.$ext"
            else
                req "$label" "$v" "$URL$path.$ext"
            fi
        fi
        if [ "$st" = 500 ] || [ "$st" = 000 ]; then
            echo "FAIL $label: $st: $(head -c 120 "$WORK/body" | tr -cd '[:print:]')"; fail=1
        fi
        body_ok "$label" "$v"
    done
done < <(sed -nE 's/^ *\{route_kind::(route|websocket), "([^"]*:[a-z][^"]*)", (true|false), "([^"]*)"\}.*/\1 \2 \4/p' "$ROUTES")

stop

if grep -v "Remote side closed read pipe" "$WORK/kismet.log" | grep -E "FATAL|lock order|Uncaught"; then
    echo "FAIL: errors in the server output"; fail=1
fi

[ $fail = 0 ] && echo "PASS" || echo "FAILED"
exit $fail
