#!/bin/bash
# Check that configure's -Wno-* lists (WNOCXXFLAGS, WNOCFLAGS, USBWIFI_WNOCFLAGS) hold every
# warning option the compiler knows, whatever the user's CFLAGS/CPPFLAGS; with gcc 12 and
# CPPFLAGS=-D_FORTIFY_SOURCE=3 they used to come out empty.
#
# Usage: test/build_flags/wno_probe.sh [configured kismet tree]
# Compiles empty programs with the configured compilers; nothing in the tree is built.

set -f

HERE=$(cd "$(dirname "$0")" && pwd)
K=$(cd "${1:-$HERE/../..}" && pwd)

[ -f "$K/config.status" ] || { echo "FAIL: $K is not configured"; exit 1; }
[ -f "$K/configure" ] || { echo "FAIL: no $K/configure"; exit 1; }

subst() {
    (cd "$K" && echo "@$1@" | ./config.status -q --file=-:-)
}

# The warnings configure probes for each list, read from configure itself
candidates() {
    awk -v var="$1" '
        index($0, "checking which warnings can be disabled for " var "\"") { want = 1; next }
        want && /for kis_wno in / { sub(/.*for kis_wno in /, ""); sub(/; do.*/, ""); print; exit }
    ' "$K/configure"
}

fail=0

check() {
    local var=$1 lang=$2 compiler=$3 got want="" w list
    list=$(candidates "$var")
    if [ -z "$list" ]; then
        echo "FAIL: no candidate warnings for $var in configure"
        fail=1
        return
    fi
    got=$(subst "$var")
    for w in $list; do
        # No user flags here, so -Werror only trips on an option the compiler doesn't know
        if echo 'int main(void) { return 0; }' | \
                $compiler -Werror -W"$w" -x "$lang" -c -o /dev/null - > /dev/null 2>&1; then
            want="$want -Wno-$w"
        fi
    done
    if [ "$(echo $got)" != "$(echo $want)" ]; then
        echo "FAIL: $var is '$(echo $got)', $compiler knows '$(echo $want)'"
        fail=1
    else
        echo "ok: $var '$(echo $got)'"
    fi
}

check WNOCXXFLAGS c++ "$(subst CXX)"
check WNOCFLAGS c "$(subst CC)"
check USBWIFI_WNOCFLAGS c "$(subst CC)"

[ $fail -eq 0 ] && echo "PASS: configure's -Wno-* lists match the warnings the compiler knows"
exit $fail
