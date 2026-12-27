#!/bin/bash
# Drives a Kismet build's web server with requests a page on another site could make, and
# checks that state-changing requests from another site are refused unless they carry their
# own token, while same-origin pages, curl and token clients keep working, and that the
# session cookie is SameSite=Strict.  Also that passwords from another site are refused
# before they're counted toward a lockout, that URI, websocket URI and basic auth passwords
# have separate lockouts, that a URI password is checked whenever no Basic user:password came
# with it, and that remote capture helpers' websocket logins still work, with a 401 for a
# wrong password over TLS.
#
# Usage: test/httpd_origin/run.sh [kismet build dir]
# Needs curl; uses ports $HTTPD_ORIGIN_TEST_PORT (2731 by default) and
# $HTTPD_ORIGIN_TEST_SSL_PORT (the next one) on 127.0.0.1, binds 127.0.1.x and 127.0.2.x
# as client addresses, and no remote capture port or log files.

HERE=$(cd "$(dirname "$0")" && pwd)
K=$(cd "${1:-$HERE/../..}" && pwd)
PORT=${HTTPD_ORIGIN_TEST_PORT:-2731}
SPORT=${HTTPD_ORIGIN_TEST_SSL_PORT:-$((PORT + 1))}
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
if curl -sk -o /dev/null -m 2 "https://127.0.0.1:$SPORT/"; then
    echo "FAIL: something already listens on port $SPORT"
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
    curl -s -o "$WORK/body" -w '%{http_code}' -m 2 --http1.1 -H 'Connection: Upgrade' -H 'Upgrade: websocket' \
        -H 'Sec-WebSocket-Version: 13' -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' "${h[@]}" "$@"
}

# wsburst N ORIGIN SEC_FETCH_SITE [curl args...] URL: N websocket upgrades, counted as burst does
wsburst() {
    local n=$1; shift
    for i in $(seq 1 "$n"); do ws "$@"; echo; done | sort | uniq -c | awk '{ printf "%s%sx%s", s, $2, $1; s = "," }'
}

# getc ORIGIN SEC_FETCH_SITE [curl args...] PATH: a GET, as a browser sends it
getc() {
    local o=$1 s=$2; shift 2
    local h=()
    mapfile -t h < <(site "$o" "$s")
    code "${h[@]}" "$@"
}

login_code() {
    code -u "$1" "$URL/session/check_login"
}

# burst N ORIGIN SEC_FETCH_SITE [curl args...] URL: N GETs; prints how many answered each code
burst() {
    local n=$1; shift
    for i in $(seq 1 "$n"); do getc "$@"; echo; done | sort | uniq -c | awk '{ printf "%s%sx%s", s, $2, $1; s = "," }'
}

# retry_after [curl args...]: the Retry-After of a request's reply, or none
retry_after() {
    curl -s -o /dev/null -D "$WORK/rahdr" -m 5 "$@"
    tr -d '\r' < "$WORK/rahdr" | awk 'tolower($1) == "retry-after:" { print $2; f = 1 } END { if (!f) print "none" }'
}

# alerts PATTERN [curl login args]: how many raised alerts' text matches; basic auth by default
alerts() {
    local p=$1; shift
    [ $# -eq 0 ] && set -- -u $AUTH
    curl -s "$@" "$URL/alerts/all_alerts.json" | grep -o '"kismet.alert.text": *"[^"]*"' | grep -c "$p"
}

# loglines PATTERN: how many server log lines match
loglines() {
    grep -c "$1" "$WORK/$name/kismet.log"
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
    expect "first-run cross-site GET with an empty URI login, ignored" 401 \
        "$(getc $EVIL cross-site "$URL/system/status.json?user=&password=")"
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
    # libwebsockets remote capture sends Host: <host> and Origin: http://<host>, neither with the port
    expect "remote-capture style websocket, URI login" 101 \
        "$(ws http://127.0.0.1 - -H 'Host: 127.0.0.1' "$URL/eventbus/events.ws?user=origintest&password=origintest")"
    expect "remote-capture style websocket, Sec-Fetch-Site cross-site, URI login" 403 \
        "$(ws http://127.0.0.1 cross-site -H 'Host: 127.0.0.1' "$URL/eventbus/events.ws?user=origintest&password=origintest")"
    expect "websocket, Origin without the port, Host with it, URI login" 403 \
        "$(ws http://127.0.0.1 - "$URL/eventbus/events.ws?user=origintest&password=origintest")"
    expect "cross-site websocket, URI login" 403 \
        "$(ws $EVIL - "$URL/eventbus/events.ws?user=origintest&password=origintest")"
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
    n=$(grep -c 'request for .* from another site' "$WORK/$name/kismet.log")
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
    expect "cross-site GET read-only with the cookie and a wrong URI password still served" 200 \
        "$(getc $EVIL cross-site -b "$WORK/jar4" "$URL/system/status.json?user=evil&password=evilevil")"
    expect "cross-site GET read-only with a bearer token and a wrong URI password still served" 200 \
        "$(getc $EVIL cross-site -H "Authorization: Bearer $token" "$URL/system/status.json?user=evil&password=evilevil")"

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
    expect "cross-site GET with a URI password refused, unchecked" 403 \
        "$(getc $EVIL cross-site "$CLOSE?user=origintest&password=origintest")"
    expect "same-origin GET with a URI password reaches the handler" yes \
        "$(reached "$(getc $SELF same-origin "$CLOSE?user=origintest&password=origintest")")"
    expect "GET with a URI password, no Origin or Sec-Fetch-Site, reaches the handler" yes \
        "$(reached "$(getc - - "$CLOSE?user=origintest&password=origintest")")"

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
    expect "cross-site GET with a URI password from the allowed origin reaches the handler" yes \
        "$(reached "$(getc $UI cross-site "$CLOSE?user=origintest&password=origintest")")"
    expect "cross-site GET with a URI password from another origin" 403 \
        "$(getc $EVIL cross-site "$CLOSE?user=origintest&password=origintest")"
    stop
fi

# Passwords from another site are refused before they're checked, so a page can't use up the
# lockout of its visitor's address (httpd.login.max_failures)
XU=xsiteuser7
XP=xsitepass9
STATUS=$URL/system/status.json
XLOG='web login password sent from another site'

if start xsite-lockout httpd.username=origintest httpd.password=origintest; then
    # First, so the one rate limited log line is the one with hostile Origin text: invalid
    # UTF-8 and over the length cap (the parser refuses control bytes in a header outright)
    hostile=$(printf 'http://evil\300\200\377%0300d.example' 0)
    # Read-only GETs go on without a login (401 here), anything else is refused
    expect "cross-site URI password, hostile Origin" 401 \
        "$(getc "$hostile" - "$STATUS?user=$XU&password=$XP")"
    expect "20 cross-site URI passwords, read-only route" 401x20 \
        "$(burst 20 $EVIL cross-site "$STATUS?user=$XU&password=$XP")"
    expect "20 URI passwords, foreign Origin only, state-changing route" 403x20 \
        "$(burst 20 $EVIL - "$CLOSE?user=$XU&password=$XP")"
    expect "20 cross-site basic auth passwords, read-only route" 401x20 \
        "$(burst 20 $EVIL cross-site -u "$XU:$XP" "$STATUS")"
    expect "20 basic auth passwords, foreign Origin only, state-changing route" 403x20 \
        "$(burst 20 $EVIL - -u "$XU:$XP" "$CLOSE")"
    expect "20 cross-site empty URI passwords" 401x20 \
        "$(burst 20 $EVIL cross-site "$STATUS?user=&password=")"
    expect "20 same-site (another port) URI passwords" 401x20 \
        "$(burst 20 http://127.0.0.1:9 same-site "$STATUS?user=$XU&password=$XP")"
    # The route's own answer: status.json takes GET and POST only
    expect "20 cross-site HEAD with URI passwords, read-only route" 405x20 \
        "$(burst 20 $EVIL cross-site -I "$STATUS?user=$XU&password=$XP")"
    expect "cross-site POST with a URI password, read-only route" 403 \
        "$(form $EVIL cross-site --data 'json={}' "$STATUS?user=$XU&password=$XP")"
    expect "cross-site PUT with basic auth, read-only route" 403 \
        "$(getc $EVIL cross-site -X PUT -u "$XU:$XP" "$STATUS")"
    expect "cross-site websocket, URI password" 403 \
        "$(ws $EVIL cross-site "$URL/eventbus/events.ws?user=$XU&password=$XP")"
    expect "cross-site websocket, basic auth" 403 \
        "$(ws $EVIL - -u "$XU:$XP" "$URL/eventbus/events.ws")"
    expect "cross-site URI password, right password, gives no login" 401 \
        "$(getc $EVIL cross-site "$STATUS?user=origintest&password=origintest")"
    expect "cross-site basic auth, right password, gives no login" 401 \
        "$(getc $EVIL cross-site -u $AUTH "$STATUS")"

    expect "same-origin basic login after the bursts" 200 \
        "$(getc $SELF same-origin -u $AUTH "$URL/session/check_login")"
    expect "same-origin URI login after the bursts" 200 \
        "$(getc $SELF same-origin "$URL/session/check_login?user=origintest&password=origintest")"
    expect "basic login with no Origin after the bursts" 200 "$(login_code $AUTH)"
    expect "no LOGINLOCKOUT alert" 0 "$(alerts 'Refusing')"
    sleep 1
    expect "no lockout logged" 0 "$(loglines 'Refusing .* web login passwords from')"
    expect "one refusal line for all the bursts" 1 "$(loglines "$XLOG")"
    expect "refusal line has no username or password" 0 \
        "$(grep "$XLOG" "$WORK/$name/kismet.log" | grep -c -e $XU -e $XP)"
    expect "refusal line is the hostile Origin's" 1 "$(grep "$XLOG" "$WORK/$name/kismet.log" | grep -c 'origin http://evil')"
    if grep "$XLOG" "$WORK/$name/kismet.log" | LC_ALL=C grep -q $'[\001-\010\016-\037\200-\377]'; then
        expect "no raw control or invalid UTF-8 bytes in the refusal line" yes no
    else
        expect "no raw control or invalid UTF-8 bytes in the refusal line" yes yes
    fi
    if grep "$XLOG" "$WORK/$name/kismet.log" | grep -q '0\{120\}'; then
        expect "Origin in the refusal line capped at 128" yes no
    else
        expect "Origin in the refusal line capped at 128" yes yes
    fi
    stop
fi

# A page's <img> or navigation on plain HTTP to a LAN address sends no Origin or
# Sec-Fetch-Site, so its URI passwords count; they lock out only URI password logins
if start uri-lockout httpd.username=origintest httpd.password=origintest httpd.login.lockout=10; then
    expect "20 wrong URI passwords with no Origin or Sec-Fetch-Site" 401x10,429x10 \
        "$(burst 20 - - "$STATUS?user=$XU&password=$XP")"
    expect "basic login not locked out by URI password failures" 200 "$(login_code $AUTH)"
    expect "same-origin basic login not locked out" 200 \
        "$(getc $SELF same-origin -u $AUTH "$URL/session/check_login")"
    expect "URI login locked out" 429 "$(code "$URL/session/check_login?user=origintest&password=origintest")"
    expect "429 names the URI kind" 1 "$(grep -c 'wrong URI' "$WORK/body")"
    expect "LOGINLOCKOUT names the URI kind" 1 "$(alerts 'Refusing URI')"
    expect "no basic auth lockout" 0 "$(alerts 'Refusing Basic')"
    expect "lockout log line names the URI kind" 1 "$(loglines '^ERROR: Refusing URI .* web login passwords from')"

    # A cross-site password from a locked out address is ignored (or refused), never a 429,
    # and its lockout isn't extended
    ra=$(retry_after "$STATUS?user=$XU&password=$XP")
    expect "cross-site URI passwords from the locked out address, read-only route" 401x20 \
        "$(burst 20 $EVIL cross-site "$STATUS?user=$XU&password=$XP")"
    expect "cross-site URI password from the locked out address, state-changing route" 403 \
        "$(getc $EVIL cross-site "$CLOSE?user=$XU&password=$XP")"
    expect "cross-site basic auth from the locked out address" 401 \
        "$(getc $EVIL cross-site -u "$XU:$XP" "$STATUS")"
    ra2=$(retry_after "$STATUS?user=$XU&password=$XP")
    if [ "$ra" != none ] && [ "$ra2" != none ] && [ "$ra2" -le "$ra" ]; then
        expect "lockout not extended" yes yes
    else
        expect "lockout not extended" yes "no (Retry-After $ra, then $ra2)"
    fi
    expect "one LOGINLOCKOUT alert" 1 "$(alerts 'Refusing')"
    case $ra2 in ''|*[!0-9]*) ra2=10 ;; esac
    sleep $((ra2 + 1))
    expect "URI login after the lockout ends" 200 \
        "$(code "$URL/session/check_login?user=origintest&password=origintest")"
    stop
fi

# Same-site basic auth failures still lock out basic auth, and only that
if start basic-lockout httpd.username=origintest httpd.password=origintest; then
    curl -s -o /dev/null -c "$WORK/jar6" -u $AUTH "$URL/session/check_login"
    expect "10 wrong same-origin basic auth passwords" 401x10 \
        "$(burst 10 $SELF same-origin -u "$XU:$XP" "$STATUS")"
    expect "same-origin basic login locked out" 429 \
        "$(getc $SELF same-origin -u $AUTH "$URL/session/check_login")"
    expect "429 names the basic auth kind" 1 "$(grep -c 'wrong Basic auth' "$WORK/body")"
    expect "URI login not locked out by basic auth failures" 200 \
        "$(code "$URL/session/check_login?user=origintest&password=origintest")"
    expect "cross-site basic auth from the locked out address" 401 \
        "$(getc $EVIL cross-site -u "$XU:$XP" "$STATUS")"
    expect "cross-site basic auth from the locked out address, POST" 403 \
        "$(form $EVIL cross-site -u "$XU:$XP" --data 'json={}' "$STATUS")"
    expect "LOGINLOCKOUT names basic auth" 1 "$(alerts 'Refusing Basic auth' -b "$WORK/jar6")"
    expect "lockout log line names basic auth" 1 "$(loglines '^ERROR: Refusing Basic auth web login passwords from')"
    stop
fi

# An Authorization header without a Basic user:password doesn't hide a URI password: it is
# checked and counted as if the header weren't there.  A Basic user:password wins over it.
GOOD="user=origintest&password=origintest"
if start other-creds httpd.username=origintest httpd.password=origintest; then
    expect "stale Bearer token and the right URI password" 200 \
        "$(code -H 'Authorization: Bearer stale' "$STATUS?$GOOD")"
    expect "unknown scheme and the right URI password" 200 \
        "$(code -H 'Authorization: Foo bar' "$STATUS?$GOOD")"
    expect "Basic with no colon and the right URI password" 200 \
        "$(code -H 'Authorization: Basic Zm9v' "$STATUS?$GOOD")"
    expect "lowercase basic scheme and the right URI password" 200 \
        "$(code -H 'Authorization: basic b3JpZ2ludGVzdDpvcmlnaW50ZXN0' "$STATUS?$GOOD")"
    expect "wrong Basic user:password wins over the right URI password" 401 \
        "$(code -u "$XU:$XP" "$STATUS?$GOOD")"
    curl -s -o /dev/null -c "$WORK/jar7" -u $AUTH "$URL/session/check_login"
    token=$(awk '$6 ~ /^KISMET/ { print $7 }' "$WORK/jar7" | head -1)
    [ -n "$token" ] || { echo "FAIL $name: no session token"; fail=1; }
    expect "10 valid Bearer tokens with wrong URI passwords" 200x10 \
        "$(burst 10 - - -H "Authorization: Bearer $token" "$STATUS?user=$XU&password=$XP")"
    expect "URI login not locked out by them" 200 "$(code "$STATUS?$GOOD")"
    expect "10 stale Bearer tokens with wrong URI passwords" 401x10 \
        "$(burst 10 - - -H 'Authorization: Bearer stale' "$STATUS?user=$XU&password=$XP")"
    expect "URI login locked out by them" 429 "$(code "$STATUS?$GOOD")"
    expect "stale Bearer and the right URI password, locked out" 429 \
        "$(code -H 'Authorization: Bearer stale' "$STATUS?$GOOD")"
    expect "basic login not locked out" 200 "$(login_code $AUTH)"
    expect "cross-site stale Bearer and a URI password, state-changing route" 403 \
        "$(getc $EVIL cross-site -H 'Authorization: Bearer stale' "$CLOSE?user=$XU&password=$XP")"
    expect "LOGINLOCKOUT names the URI kind" 1 "$(alerts 'Refusing URI')"
    stop
fi

# URI passwords on websockets, as remote capture helpers send them, have their own lockout:
# a page's <img> URI passwords can't lock out the helpers, and the reverse
WS=$URL/eventbus/events.ws
if start ws-lockout httpd.username=origintest httpd.password=origintest; then
    expect "10 wrong URI passwords with no Origin" 401x10 "$(burst 10 - - "$STATUS?user=$XU&password=$XP")"
    expect "URI login locked out" 429 "$(code "$STATUS?$GOOD")"
    expect "helper websocket URI login not locked out" 101 "$(ws $SELF - "$WS?$GOOD")"
    expect "same-origin browser websocket URI login not locked out" 101 "$(ws $SELF same-origin "$WS?$GOOD")"
    expect "no websocket lockout" 0 "$(alerts 'Refusing websocket')"
    stop
fi

if start ws-lockout-2 httpd.username=origintest httpd.password=origintest; then
    expect "10 wrong helper websocket URI passwords" 401x10 "$(wsburst 10 $SELF - "$WS?user=$XU&password=$XP")"
    expect "helper websocket URI login locked out" 429 "$(ws $SELF - "$WS?$GOOD")"
    expect "429 names the websocket kind" 1 "$(grep -c 'wrong websocket URI' "$WORK/body")"
    expect "cross-site websocket from the locked out address, refused unchecked" 403 \
        "$(ws $EVIL - "$WS?$GOOD")"
    expect "URI login not locked out" 200 "$(code "$STATUS?$GOOD")"
    expect "basic login not locked out" 200 "$(login_code $AUTH)"
    expect "websocket with a session cookie not locked out" 101 \
        "$(curl -s -o /dev/null -c "$WORK/jar8" -u $AUTH "$URL/session/check_login"; ws $SELF same-origin -b "$WORK/jar8" "$WS")"
    expect "LOGINLOCKOUT names the websocket kind" 1 "$(alerts 'Refusing websocket URI (?user=&password=) web login')"
    expect "no URI lockout" 0 "$(alerts 'Refusing URI')"
    sleep 1
    expect "lockout log line names the websocket kind" 1 \
        "$(loglines '^ERROR: Refusing websocket URI (?user=&password=) web login passwords from')"
    stop
fi

# Many refusals: one line per address a minute, 10 a minute in all, and the server keeps up
if start xsite-flood httpd.username=origintest httpd.password=origintest; then
    t0=$(date +%s)
    # macOS loopback has only 127.0.0.1, so the many-address checks need 127.0.1.x to bind
    multi=yes
    curl -s -o /dev/null -m 5 --interface 127.0.1.1 "$STATUS" || [ $? != 45 ] || multi=no
    if [ $multi = yes ]; then
        got=$(for i in $(seq 0 299); do
                getc $EVIL cross-site --interface "127.0.$((1 + i / 250)).$((i % 250 + 1))" \
                    "$STATUS?user=$XU&password=$XP"; echo
            done | sort | uniq -c | awk '{ printf "%s%sx%s", s, $2, $1; s = "," }')
        expect "300 cross-site passwords from 300 addresses" 401x300 "$got"
    else
        echo "skip 300 cross-site passwords from 300 addresses: can't bind 127.0.1.1"
    fi
    # One -o covers only the first URL, so the bodies are filtered out instead
    got=$(curl -s -w 'CODE:%{http_code}\n' -m 120 -H "Origin: $EVIL" -H 'Sec-Fetch-Site: cross-site' \
        "$STATUS?user=$XU&password=[1-5000]" | grep -o 'CODE:[0-9]*' | sed 's/^CODE://' | sort | uniq -c | \
        awk '{ printf "%s%sx%s", s, $2, $1; s = "," }')
    expect "5000 cross-site passwords from one address" 401x5000 "$got"
    t1=$(date +%s)
    sleep 1
    n=$(loglines "$XLOG")
    bound=$(( 10 * (1 + (t1 - t0) / 60) ))
    if [ $multi = no ]; then
        echo "skip refusal lines capped: needs the many-address flood"
    elif [ "$n" -ge 10 ] && [ "$n" -le "$bound" ]; then
        expect "refusal lines capped" yes yes
    else
        expect "refusal lines capped" "10-$bound" "$n"
    fi
    if kill -0 $pid 2>/dev/null; then expect "server alive after the flood" yes yes
    else expect "server alive after the flood" yes no; fi
    expect "same-origin login after the flood" 200 \
        "$(getc $SELF same-origin -u $AUTH "$URL/session/check_login")"
    expect "no LOGINLOCKOUT alert after the flood" 0 "$(alerts 'Refusing')"
    stop
fi

# Over TLS libwebsockets 4.3 still sends Origin: http://<host>, which isn't this origin; only a
# helper-shaped websocket with a URI password is let through
SURL=https://127.0.0.1:$SPORT
if start tls httpd.username=origintest httpd.password=origintest httpd.ssl.enabled=true \
        "httpd.ssl.port=$SPORT"; then
    for i in $(seq 1 30); do
        curl -sk -o /dev/null -m 2 "$SURL/session/check_setup_ok" && break
        sleep 1
    done
    expect "TLS helper websocket, http Origin, URI login" 101 \
        "$(ws http://127.0.0.1 - -k -H 'Host: 127.0.0.1' "$SURL/eventbus/events.ws?user=origintest&password=origintest")"
    expect "TLS helper websocket, https Origin, URI login" 101 \
        "$(ws https://127.0.0.1 - -k -H 'Host: 127.0.0.1' "$SURL/eventbus/events.ws?user=origintest&password=origintest")"
    expect "TLS helper-shaped websocket with Sec-Fetch-Site" 403 \
        "$(ws http://127.0.0.1 cross-site -k -H 'Host: 127.0.0.1' "$SURL/eventbus/events.ws?user=origintest&password=origintest")"
    expect "TLS websocket, http Origin, Host with the port" 403 \
        "$(ws http://127.0.0.1 - -k "$SURL/eventbus/events.ws?user=origintest&password=origintest")"
    expect "TLS websocket, http Origin, basic auth" 403 \
        "$(ws http://127.0.0.1 - -k -H 'Host: 127.0.0.1' -u $AUTH "$SURL/eventbus/events.ws")"
    expect "TLS GET, http Origin, URI password, ignored" 401 \
        "$(getc http://127.0.0.1 - -k -H 'Host: 127.0.0.1' "$SURL/system/status.json?user=origintest&password=origintest")"
    expect "TLS GET, same origin, URI password" 200 \
        "$(getc $SURL same-origin -k "$SURL/system/status.json?user=origintest&password=origintest")"
    # A helper with the wrong password hears that, not a cross-site refusal; it counts toward
    # the websocket lockout, which it then sees
    expect "TLS helper websocket, wrong URI password" 401 \
        "$(ws http://127.0.0.1 - -k -H 'Host: 127.0.0.1' "$SURL/eventbus/events.ws?user=origintest&password=wrong")"
    expect "401 is the login text" 1 "$(grep -c '<h1>401 Permission denied</h1>' "$WORK/body")"
    expect "TLS helper-shaped websocket with Sec-Fetch-Site, wrong password" 403 \
        "$(ws http://127.0.0.1 cross-site -k -H 'Host: 127.0.0.1' "$SURL/eventbus/events.ws?user=origintest&password=wrong")"
    expect "9 more wrong TLS helper passwords" 401x9 \
        "$(wsburst 9 http://127.0.0.1 - -k -H 'Host: 127.0.0.1' "$SURL/eventbus/events.ws?user=origintest&password=wrong")"
    expect "TLS helper locked out" 429 \
        "$(ws http://127.0.0.1 - -k -H 'Host: 127.0.0.1' "$SURL/eventbus/events.ws?user=origintest&password=origintest")"
    expect "TLS same-origin URI password not locked out" 200 \
        "$(getc $SURL same-origin -k "$SURL/system/status.json?user=origintest&password=origintest")"
    stop
fi

if [ $fail -ne 0 ]; then
    echo "httpd_origin: FAILED"
    exit 1
fi
echo "httpd_origin: all passed"
