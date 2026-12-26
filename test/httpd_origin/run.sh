#!/bin/bash
# Drives a Kismet build's web server with requests a page on another site could make, and
# checks that state-changing requests from another site are refused unless they carry their
# own token, while same-origin pages, curl and token clients keep working, and that the
# session cookie is SameSite=Strict.
#
# Usage: test/httpd_origin/run.sh [kismet build dir]
# Needs curl; uses port $HTTPD_ORIGIN_TEST_PORT (2731 by default) on 127.0.0.1, and no
# remote capture port or log files.

HERE=$(cd "$(dirname "$0")" && pwd)
K=$(cd "${1:-$HERE/../..}" && pwd)
PORT=${HTTPD_ORIGIN_TEST_PORT:-2731}
URL=http://127.0.0.1:$PORT
SELF=http://127.0.0.1:$PORT
GEN=$URL/auth/apikey/generate.cmd
EVIL=http://evil.example
UI=http://ui.example:8080
AUTH=origintest:origintest
WORK=$(mktemp -d) || { echo "FAIL: mktemp"; exit 1; }
if [ -n "$KEEP" ]; then echo "work dir: $WORK"; else trap 'rm -rf "$WORK"' EXIT; fi

if curl -s -o /dev/null -m 2 "$URL/"; then
    echo "FAIL: something already listens on port $PORT"
    exit 1
fi

pid=
fail=0
name=

# start NAME [override lines...]
start() {
    name=$1; shift
    mkdir -p "$WORK/$name/home"
    {
        for l in "$@"; do printf "%s\n" "$l"; done
        printf "httpd.bind_address=127.0.0.1\nhttpd.port=%s\nkismet.remote_capture.enabled=false\n" "$PORT"
        printf "logging.enabled=false\n"
    } > "$WORK/$name/override.conf"

    (cd "$K" && exec ./kismet -f "$K/conf/kismet.conf" --homedir "$WORK/$name/home" --confdir "$K/conf" \
        --datadir "$K" --no-ncurses --override "$WORK/$name/override.conf" > "$WORK/$name/kismet.log" 2>&1) &
    pid=$!

    for i in $(seq 1 30); do
        kill -0 $pid 2>/dev/null || break
        curl -s -o /dev/null "$URL/session/check_setup_ok" && return 0
        sleep 1
    done
    echo "FAIL $name: Kismet did not start:"; tail -5 "$WORK/$name/kismet.log"
    stop
    return 1
}

stop() {
    [ -n "$pid" ] && { kill $pid 2>/dev/null; wait $pid 2>/dev/null; }
    pid=
}

# expect LABEL WANT GOT
expect() {
    if [ "$3" = "$2" ]; then
        echo "ok   $name: $1 ($3)"
    else
        echo "FAIL $name: $1: wanted $2, got $3"; fail=1
    fi
}

# code [curl args...]: the HTTP status of a request
code() {
    curl -s -o "$WORK/body" -w '%{http_code}' -m 5 "$@"
}

# site ORIGIN SEC_FETCH_SITE: browser headers; - leaves a header out
site() {
    [ "$1" != - ] && printf -- '-H\nOrigin: %s\n' "$1"
    [ "$2" != - ] && printf -- '-H\nSec-Fetch-Site: %s\n' "$2"
}

# form ORIGIN SEC_FETCH_SITE [curl args...] PATH: a form POST, as a browser sends it
form() {
    local o=$1 s=$2; shift 2
    local h=()
    mapfile -t h < <(site "$o" "$s")
    code -X POST -H 'Content-Type: application/x-www-form-urlencoded' "${h[@]}" "$@"
}

# ws ORIGIN SEC_FETCH_SITE [curl args...] PATH: a websocket upgrade
ws() {
    local o=$1 s=$2; shift 2
    local h=()
    mapfile -t h < <(site "$o" "$s")
    curl -s -o /dev/null -w '%{http_code}' -m 2 --http1.1 -H 'Connection: Upgrade' -H 'Upgrade: websocket' \
        -H 'Sec-WebSocket-Version: 13' -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' "${h[@]}" "$@"
}

login_code() {
    code -u "$1" "$URL/session/check_login"
}

# First run: no login yet
if start firstrun; then
    # First, so the rate limit lets its log line through
    expect "first-run non-standard method from another site" 403 \
        "$(form $EVIL cross-site -X KISTEST --data 'username=evil&password=evilevil' "$URL/session/set_password")"
    sleep 1
    if grep 'from another site' "$WORK/$name/kismet.log" | grep -q 'a KISTEST request'; then
        expect "refusal log names the method" yes yes
    else
        expect "refusal log names the method" yes no
    fi
    # The empty login matches until setup is done; each case must leave setup open
    expect "first-run set_password from another site, empty URI login" 403 \
        "$(form $EVIL cross-site --data 'username=evil&password=evilevil' "$URL/session/set_password?user=&password=")"
    expect "first-run setup open after empty URI login" 500 "$(code "$URL/session/check_setup_ok")"
    expect "first-run set_password from another site, empty basic auth" 403 \
        "$(form $EVIL cross-site -H 'Authorization: Basic Og==' --data 'username=evil&password=evilevil' "$URL/session/set_password")"
    expect "first-run setup open after empty basic auth" 500 "$(code "$URL/session/check_setup_ok")"
    expect "first-run set_password from another site" 403 \
        "$(form $EVIL cross-site --data 'username=evil&password=evilevil' "$URL/session/set_password")"
    expect "first-run set_password, foreign Origin only" 403 \
        "$(form $EVIL - --data 'username=evil&password=evilevil' "$URL/session/set_password")"
    expect "first-run set_password, Origin null" 403 \
        "$(form null - --data 'username=evil&password=evilevil' "$URL/session/set_password")"
    expect "first-run set_password from the same site, another port" 403 \
        "$(form http://127.0.0.1:9 same-site --data 'username=evil&password=evilevil' "$URL/session/set_password")"
    # check_setup_ok answers 500 while no login is set
    expect "first-run setup still open" 500 "$(code "$URL/session/check_setup_ok")"
    expect "first-run set_password from the sensor's own page" 200 \
        "$(form $SELF same-origin --data 'username=origintest&password=origintest' "$URL/session/set_password")"
    expect "login set by the sensor's own page" 200 "$(login_code $AUTH)"
    expect "attacker login refused" 401 "$(login_code evil:evilevil)"
    stop
fi

if start firstrun-curl; then
    expect "first-run set_password from curl" 200 \
        "$(form - - --data 'username=origintest&password=origintest' "$URL/session/set_password")"
    expect "login set by curl" 200 "$(login_code $AUTH)"
    stop
fi

# Logged in through a session cookie; the login is set through the API so it can be changed
if start cookie; then
    form - - --data 'username=origintest&password=origintest' "$URL/session/set_password" > /dev/null
    curl -s -o /dev/null -D "$WORK/hdr" -c "$WORK/jar" -u $AUTH "$URL/session/check_login"
    setcookie=$(tr -d '\r' < "$WORK/hdr" | grep -i '^set-cookie:' | head -1)
    case "$setcookie" in
        *"; HttpOnly; SameSite=Strict"*) expect "session cookie SameSite=Strict, HttpOnly" yes yes ;;
        *) expect "session cookie SameSite=Strict, HttpOnly" yes "no: $setcookie" ;;
    esac
    token=$(awk '$6 ~ /^KISMET/ { print $7 }' "$WORK/jar" | head -1)
    [ -n "$token" ] || { echo "FAIL $name: no session cookie"; fail=1; }

    gen='json={"name":"t1","role":"readonly","duration":0}'

    expect "cross-site form POST with the cookie, set_password" 403 \
        "$(form $EVIL cross-site -b "$WORK/jar" --data 'username=evil&password=evilevil' "$URL/session/set_password")"
    expect "old login still works" 200 "$(login_code $AUTH)"
    expect "attacker login refused" 401 "$(login_code evil:evilevil)"
    expect "cross-site set_password, foreign Origin only, with the cookie" 403 \
        "$(form $EVIL - -b "$WORK/jar" --data 'username=evil&password=evilevil' "$URL/session/set_password")"
    expect "old login still works" 200 "$(login_code $AUTH)"
    expect "cross-site form POST with the cookie, apikey/generate" 403 \
        "$(form $EVIL cross-site -b "$WORK/jar" --data "$gen" "$GEN")"
    expect "foreign Origin only (older browser) with the cookie" 403 \
        "$(form $EVIL - -b "$WORK/jar" --data "$gen" "$GEN")"
    expect "Origin null with the cookie" 403 \
        "$(form null - -b "$WORK/jar" --data "$gen" "$GEN")"
    expect "same-site page on another port with the cookie" 403 \
        "$(form http://127.0.0.1:9 same-site -b "$WORK/jar" --data "$gen" "$GEN")"
    expect "unknown Sec-Fetch-Site with the cookie" 403 \
        "$(form $SELF bogus -b "$WORK/jar" --data "$gen" "$GEN")"
    expect "Origin on another port, no Sec-Fetch-Site" 403 \
        "$(form http://127.0.0.1:9 - -b "$WORK/jar" --data "$gen" "$GEN")"
    expect "Origin https on the same port, no Sec-Fetch-Site" 403 \
        "$(form https://127.0.0.1:$PORT - -b "$WORK/jar" --data "$gen" "$GEN")"
    expect "cross-site PUT with the cookie" 403 \
        "$(form $EVIL cross-site -X PUT -b "$WORK/jar" --data "$gen" "$GEN")"
    expect "cross-site POST with ambient basic auth" 403 \
        "$(form $EVIL cross-site -u $AUTH --data "$gen" "$GEN")"
    expect "cross-site websocket with the cookie" 403 \
        "$(ws $EVIL cross-site -b "$WORK/jar" "$URL/eventbus/events.ws")"
    expect "cross-site GET with the cookie still served" 200 \
        "$(code -H "Origin: $EVIL" -H 'Sec-Fetch-Site: cross-site' -b "$WORK/jar" "$URL/system/status.json")"
    expect "no API key made by the refused requests" 0 \
        "$(curl -s -u $AUTH "$URL/auth/apikey/list.json" | grep -c '"t1"')"

    expect "same-origin form POST with the cookie" 200 \
        "$(form $SELF same-origin -b "$WORK/jar" --data 'json={"name":"t2","role":"readonly","duration":0}' "$GEN")"
    expect "same-origin, Origin only (older browser)" 200 \
        "$(form $SELF - -b "$WORK/jar" --data 'json={"name":"t3","role":"readonly","duration":0}' "$GEN")"
    expect "Origin host in another case" 200 \
        "$(form "HTTP://127.0.0.1:$PORT" - -b "$WORK/jar" --data 'json={"name":"t4","role":"readonly","duration":0}' "$GEN")"
    expect "same-origin by Sec-Fetch-Site behind a proxy (Origin differs from Host)" 200 \
        "$(form https://kismet.proxy.example same-origin -b "$WORK/jar" --data 'json={"name":"t5","role":"readonly","duration":0}' "$GEN")"
    expect "curl POST, no Origin, with the cookie" 200 \
        "$(form - - -b "$WORK/jar" --data 'json={"name":"t6","role":"readonly","duration":0}' "$GEN")"
    expect "curl POST, basic auth" 200 \
        "$(form - - -u $AUTH --data 'json={"name":"t7","role":"readonly","duration":0}' "$GEN")"
    expect "cross-site POST with a bearer token" 200 \
        "$(form $EVIL cross-site -H "Authorization: Bearer $token" --data 'json={"name":"t8","role":"readonly","duration":0}' "$GEN")"
    expect "cross-site POST with a URI token" 200 \
        "$(form $EVIL cross-site --data 'json={"name":"t9","role":"readonly","duration":0}' "$GEN?KISMET=$token")"
    expect "cross-site websocket with a URI token" 101 \
        "$(ws $EVIL cross-site "$URL/eventbus/events.ws?KISMET=$token")"
    expect "same-origin websocket with the cookie" 101 \
        "$(ws $SELF same-origin -b "$WORK/jar" "$URL/eventbus/events.ws")"
    # libwebsockets remote capture sends Origin: http://<host>, without the port
    expect "remote-capture style websocket, URI login" 101 \
        "$(ws http://127.0.0.1 - "$URL/eventbus/events.ws?user=origintest&password=origintest")"
    expect "websocket, Origin on another port, cookie" 403 \
        "$(ws http://127.0.0.1 - -b "$WORK/jar" "$URL/eventbus/events.ws")"
    expect "websocket, no Origin, cookie" 101 \
        "$(ws - - -b "$WORK/jar" "$URL/eventbus/events.ws")"

    # Untrusted Origin text in the log: control bytes made printable, length capped, rate limited
    long=$(printf 'http://%0300d.example' 0)
    form "$(printf 'http://evil\001\033[31m.example')" - -b "$WORK/jar" --data "$gen" "$GEN" > /dev/null
    form "$long" - -b "$WORK/jar" --data "$gen" "$GEN" > /dev/null
    for i in $(seq 1 30); do
        form $EVIL cross-site -b "$WORK/jar" --data "$gen" "$GEN" > /dev/null
    done
    sleep 1
    n=$(grep -c 'from another site' "$WORK/$name/kismet.log")
    if [ "$n" -ge 1 ] && [ "$n" -le 3 ]; then
        expect "refusals logged, rate limited" yes yes
    else
        expect "refusals logged, rate limited" "1-3 lines" "$n lines"
    fi
    if grep 'from another site' "$WORK/$name/kismet.log" | LC_ALL=C grep -q $'[\001\033]'; then
        expect "no raw control bytes in the log" yes no
    else
        expect "no raw control bytes in the log" yes yes
    fi
    maxlen=$(grep 'from another site' "$WORK/$name/kismet.log" | awk '{ if (length($0) > m) m = length($0) } END { print m+0 }')
    if [ "$maxlen" -le 400 ]; then
        expect "log line length capped" yes yes
    else
        expect "log line length capped" "<= 400" "$maxlen"
    fi
    stop
fi

# GET routes that change state: refused from another site with an ambient login, like POST
GPSU=00000000-0000-0000-0000-0000000000a1
NOSRC=00000000-0000-0000-0000-0000000000b2
CLOSE=$URL/datasource/by-uuid/$NOSRC/close_source.cmd
PAUSE=$URL/datasource/by-uuid/$NOSRC/pause_source.cmd
HOP=$URL/datasource/by-uuid/$NOSRC/set_hop.cmd
REMOVE=$URL/gps/by-uuid/$GPSU/remove_gps.cmd

# getc ORIGIN SEC_FETCH_SITE [curl args...] PATH: a GET, as a browser sends it
getc() {
    local o=$1 s=$2; shift 2
    local h=()
    mapfile -t h < <(site "$o" "$s")
    code "${h[@]}" "$@"
}

# reached GOT: the datasource handler ran (it found no such source) and was not refused
reached() {
    if [ "$1" != 403 ] && grep -q 'no such datasource' "$WORK/body"; then echo yes; else echo "no ($1)"; fi
}

gps_listed() {
    curl -s -u $AUTH "$URL/gps/all_gps.json" | grep -c "$GPSU"
}

if start get-state httpd.username=origintest httpd.password=origintest \
        "gps=virtual:name=origintest,lat=0.0,lon=-140.0,uuid=$GPSU"; then
    curl -s -o /dev/null -c "$WORK/jar4" -u $AUTH "$URL/session/check_login"
    token=$(awk '$6 ~ /^KISMET/ { print $7 }' "$WORK/jar4" | head -1)
    [ -n "$token" ] || { echo "FAIL $name: no session cookie"; fail=1; }

    expect "test GPS present" 1 "$(gps_listed)"
    expect "cross-site GET remove_gps with the cookie" 403 \
        "$(getc $EVIL cross-site -b "$WORK/jar4" "$REMOVE")"
    expect "GPS kept after the refused GET" 1 "$(gps_listed)"
    expect "cross-site GET close_source with the cookie" 403 \
        "$(getc $EVIL cross-site -b "$WORK/jar4" "$CLOSE")"
    expect "same-site GET pause_source with the cookie" 403 \
        "$(getc http://127.0.0.1:9 same-site -b "$WORK/jar4" "$PAUSE")"
    expect "foreign Origin only GET set_hop with the cookie" 403 \
        "$(getc $EVIL - -b "$WORK/jar4" "$HOP")"
    expect "cross-site GET set_hop with ambient basic auth" 403 \
        "$(getc $EVIL cross-site -u $AUTH "$HOP")"
    expect "cross-site GET close_source with no login" 403 \
        "$(getc $EVIL cross-site "$CLOSE")"
    expect "cross-site GET close_source, empty URI password" 403 \
        "$(getc $EVIL cross-site "$CLOSE?user=&password=")"
    expect "cross-site GET stream close with the cookie" 403 \
        "$(getc $EVIL cross-site -b "$WORK/jar4" "$URL/streams/by-id/1/close_stream.json")"
    expect "cross-site GET log start with the cookie" 403 \
        "$(getc $EVIL cross-site -b "$WORK/jar4" "$URL/logging/by-class/kismet/start.cmd")"
    expect "cross-site HEAD close_source with the cookie, not run" 405 \
        "$(getc $EVIL cross-site -I -b "$WORK/jar4" "$CLOSE")"
    expect "cross-site POST close_source with the cookie" 403 \
        "$(form $EVIL cross-site -b "$WORK/jar4" --data 'json={}' "$CLOSE")"

    expect "cross-site GET read-only status with the cookie still served" 200 \
        "$(getc $EVIL cross-site -b "$WORK/jar4" "$URL/system/status.json")"
    expect "cross-site GET read-only all_sources with the cookie still served" 200 \
        "$(getc $EVIL cross-site -b "$WORK/jar4" "$URL/datasource/all_sources.json")"

    expect "same-origin GET close_source with the cookie reaches the handler" yes \
        "$(reached "$(getc $SELF same-origin -b "$WORK/jar4" "$CLOSE")")"
    expect "same-origin GET (Origin only) pause_source reaches the handler" yes \
        "$(reached "$(getc $SELF - -b "$WORK/jar4" "$PAUSE")")"
    expect "GET with no Origin or Sec-Fetch-Site, cookie, reaches the handler" yes \
        "$(reached "$(getc - - -b "$WORK/jar4" "$HOP")")"
    expect "GET with no headers, basic auth, reaches the handler" yes \
        "$(reached "$(getc - - -u $AUTH "$CLOSE")")"
    expect "cross-site GET with a bearer token reaches the handler" yes \
        "$(reached "$(getc $EVIL cross-site -H "Authorization: Bearer $token" "$CLOSE")")"
    expect "cross-site GET with a URI token reaches the handler" yes \
        "$(reached "$(getc $EVIL cross-site "$CLOSE?KISMET=$token")")"
    expect "cross-site GET with a URI password reaches the handler" yes \
        "$(reached "$(getc $EVIL cross-site "$CLOSE?user=origintest&password=origintest")")"

    expect "same-origin GET remove_gps with the cookie" 200 \
        "$(getc $SELF same-origin -b "$WORK/jar4" "$REMOVE")"
    expect "GPS removed by the same-origin GET" 0 "$(gps_listed)"
    stop
fi

# CORS on, reflecting any origin: cookies from other sites still refused, tokens work
if start cors-any httpd.username=origintest httpd.password=origintest httpd.cors.enabled=true; then
    curl -s -o /dev/null -c "$WORK/jar2" -u $AUTH "$URL/session/check_login"
    token=$(awk '$6 ~ /^KISMET/ { print $7 }' "$WORK/jar2" | head -1)
    expect "cross-site POST with the cookie" 403 \
        "$(form $EVIL cross-site -b "$WORK/jar2" --data 'json={"name":"c1","role":"readonly","duration":0}' "$GEN")"
    expect "cross-site POST with a bearer token" 200 \
        "$(form $EVIL cross-site -H "Authorization: Bearer $token" --data 'json={"name":"c2","role":"readonly","duration":0}' "$GEN")"
    expect "CORS preflight still answered" 200 \
        "$(code -X OPTIONS -H "Origin: $EVIL" -H 'Access-Control-Request-Method: POST' "$GEN")"
    stop
fi

# CORS on with an allowed origin: that origin may use the cookie, others may not
if start cors-allowed httpd.username=origintest httpd.password=origintest httpd.cors.enabled=true \
        "httpd.cors.allowed_origin=$UI/"; then
    curl -s -o /dev/null -c "$WORK/jar3" -u $AUTH "$URL/session/check_login"
    expect "cross-site POST with the cookie from the allowed origin" 200 \
        "$(form $UI cross-site -b "$WORK/jar3" --data 'json={"name":"a1","role":"readonly","duration":0}' "$GEN")"
    expect "cross-site POST with the cookie from another origin" 403 \
        "$(form $EVIL cross-site -b "$WORK/jar3" --data 'json={"name":"a2","role":"readonly","duration":0}' "$GEN")"
    expect "allowed host on another port" 403 \
        "$(form http://ui.example:8081 cross-site -b "$WORK/jar3" --data 'json={"name":"a3","role":"readonly","duration":0}' "$GEN")"
    expect "cross-site GET close_source with the cookie from the allowed origin reaches the handler" yes \
        "$(reached "$(getc $UI cross-site -b "$WORK/jar3" "$CLOSE")")"
    expect "cross-site GET close_source with the cookie from another origin" 403 \
        "$(getc $EVIL cross-site -b "$WORK/jar3" "$CLOSE")"
    stop
fi

if [ $fail -ne 0 ]; then
    echo "httpd_origin: FAILED"
    exit 1
fi
echo "httpd_origin: all passed"
