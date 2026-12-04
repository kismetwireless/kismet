#!/bin/bash
# Check that the CFLAGS configure settled on (the user's flags, -O3, sanitizers) reach the
# CFLAGS that C objects compile with, in the top-level Makefile and in a capture helper subdir.
#
# Usage: test/build_flags/c_cflags.sh [configured kismet tree]
# Only prints make variables; nothing is built.

set -f    # CFLAGS tokens are split on spaces below, never globbed

HERE=$(cd "$(dirname "$0")" && pwd)
K=$(cd "${1:-$HERE/../..}" && pwd)

[ -f "$K/config.status" ] || { echo "FAIL: $K is not configured"; exit 1; }

want=$(cd "$K" && echo '@CFLAGS@' | ./config.status -q --file=-:-)
[ -n "$want" ] || { echo "FAIL: no CFLAGS from $K/config.status"; exit 1; }

fail=0

check() {
    local dir=$1 line tok
    line=$(make -s --no-print-directory -C "$K/$dir" \
        --eval 'kis-print-cflags: ; @echo $(CFLAGS)' kis-print-cflags 2>/dev/null)
    if [ -z "$line" ]; then
        echo "FAIL: no CFLAGS from $dir"
        fail=1
        return
    fi
    for tok in $want; do
        case " $line " in
            *" $tok "*) ;;
            *) echo "FAIL: $dir missing configure CFLAGS '$tok'"; fail=1 ;;
        esac
    done
}

check .
check capture_linux_wifi

[ $fail -eq 0 ] && echo "PASS: configure CFLAGS ($want) reach C compiles"
exit $fail
