#!/bin/bash
# Check that every helper binary in a built tree has a .GCC.command.line section, as distro
# QA does (Gentoo's "Files built without respecting CFLAGS") when CFLAGS has -frecord-gcc-switches.
# A binary without one was compiled or, with -flto, linked without configure's CFLAGS.
#
# Usage, from a fresh tree:
#   ./configure CFLAGS="-O2 -flto -frecord-gcc-switches" CXXFLAGS="-O2 -flto -frecord-gcc-switches"
#   make
#   test/build_flags/record_switches.sh [built kismet tree]

HERE=$(cd "$(dirname "$0")" && pwd)
K=$(cd "${1:-$HERE/../..}" && pwd)

[ -f "$K/config.status" ] || { echo "FAIL: $K is not configured"; exit 1; }
command -v readelf >/dev/null || { echo "SKIP: no readelf"; exit 0; }

conf=$(cd "$K" && echo '@CFLAGS@' | ./config.status -q --file=-:-)
case " $conf " in
    *" -frecord-gcc-switches "*) ;;
    *) echo "FAIL: configure CFLAGS ($conf) lack -frecord-gcc-switches"; exit 1 ;;
esac

fail=0
n=0
while IFS= read -r -d '' bin; do
    readelf -h "$bin" >/dev/null 2>&1 || continue
    n=$((n + 1))
    if ! readelf -S -W "$bin" | grep -q '\.GCC\.command\.line'; then
        echo "FAIL: ${bin#"$K"/} has no .GCC.command.line"
        fail=1
    fi
done < <(find "$K" -path "$K/.git" -prune -o -type f -perm -u+x \( -name 'kismet' -o -name 'kismet_*' \) -print0)

[ $n -gt 0 ] || { echo "FAIL: no built kismet binaries in $K"; exit 1; }
[ $fail -eq 0 ] && echo "PASS: all $n kismet binaries record their compile flags"
exit $fail
