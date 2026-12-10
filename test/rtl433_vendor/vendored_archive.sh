#!/bin/bash
# Build the vendored rtl_433 set (rtl_433/src minus the unbuilt files, rtl433_core.c,
# rtl433_sdr.c and rtl433_stubs.c) as OUT/<flavor>/librtl433v.a with the compiler and
# sanitizer flags of tools/unit.sh's flavors, so the tests in this directory link it
# instrumented.  "oracle" builds the upstream rtl_433 binary from the same tree as
# OUT/rtl_433_up, for comparing output byte for byte.  Run where gcc-12, clang-15, librtlsdr
# and libusb headers exist (the kismet-audit-tools image):
#
#   test/rtl433_vendor/vendored_archive.sh <kismet tree> <out dir> normal|asan|ubsan|msan|tsan|fuzz|oracle...
#
# then pass --libs "<out dir>/<flavor>/librtl433v.a -lrtlsdr -lusb-1.0" to unit.sh.
set -u
[ $# -ge 3 ] || { sed -n '2,13p' "$0" >&2; exit 2; }
T=$1
OUT=$2
shift 2
C=$T/capture_sdr_rtl433_v2
V=$C/rtl_433
# Twin of capture_sdr_rtl433_v2/Makefile.in: the vendored defines (with -Dexit) and
# language flags come from its RTL433_DEFS and RTL433_STD lines.  The oracle is upstream's
# own binary, so it keeps the real exit().
DEFS=$(sed -n 's/^RTL433_DEFS = //p' "$C/Makefile.in")
STD=$(sed -n 's/^RTL433_STD = //p' "$C/Makefile.in")
[ -n "$DEFS" ] && [ -n "$STD" ] || { echo "vendored_archive: no RTL433_DEFS/RTL433_STD in $C/Makefile.in" >&2; exit 2; }
ODEFS=${DEFS//-Dexit=kis_rtl433_exit/}
INC="-I$V/include -I/usr/include/libusb-1.0"
EXCL="rtl_433.c sdr.c mongoose.c http_server.c output_mqtt.c output_influx.c output_rtltcp.c output_udp.c write_sigrok.c"
LIBS="-lrtlsdr -lusb-1.0 -lm -lpthread"
JOBS=${JOBS:-4}
rc=0

srcs() {
    for f in "$V"/src/*.c "$V"/src/devices/*.c; do
        if [ "$1" = kismet ] && [ "$(dirname "$f")" = "$V/src" ]; then
            case " $EXCL " in *" $(basename "$f") "*) continue ;; esac
        fi
        printf '%s\n' "$f"
    done
}

obj() {
    printf '%s/%s-%s.o\n' "$1" "$(basename "$(dirname "$2")")" "$(basename "$2" .c)"
}

# dir cc flags set defines; fails if any file doesn't compile
build() {
    mkdir -p "$1"
    : > "$1/warn.log"
    srcs "$4" | while read -r f; do
        printf '%s\0%s\0' "$f" "$(obj "$1" "$f")"
    done | xargs -0 -n 2 -P "$JOBS" sh -c '"$0" '"$STD $3 $5 $INC"' -c "$1" -o "$2" 2>>"'"$1"'/warn.log" || { echo "FAIL $1" >&2; exit 255; }' "$2"
}

# Objects of this build only, never stale ones left in dir by an earlier run
objs() {
    srcs "$2" | while read -r f; do obj "$1" "$f"; done
}

for fl in "$@"; do
    case $fl in
        oracle)
            build "$OUT/oracle" gcc-12 "-O2" all "$ODEFS" || { rc=1; continue; }
            mapfile -t o < <(objs "$OUT/oracle" all)
            gcc-12 -o "$OUT/rtl_433_up" "${o[@]}" $LIBS || rc=1
            continue ;;
        normal) cc=gcc-12; f="-O1 -g" ;;
        asan) cc=clang-15; f="-O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all" ;;
        ubsan) cc=clang-15; f="-O1 -g -fno-omit-frame-pointer -fsanitize=undefined -fno-sanitize-recover=all" ;;
        msan) cc=clang-15; f="-O1 -g -fno-omit-frame-pointer -fsanitize=memory -fsanitize-memory-track-origins=2" ;;
        tsan) cc=clang-15; f="-O1 -g -fno-omit-frame-pointer -fsanitize=thread" ;;
        fuzz) cc=clang-15; f="-O1 -g -fno-omit-frame-pointer -fsanitize=fuzzer-no-link,address,undefined -fno-sanitize-recover=all" ;;
        *) echo "vendored_archive: unknown flavor $fl" >&2; exit 2 ;;
    esac
    d=$OUT/$fl
    if ! build "$d" "$cc" "$f" kismet "$DEFS"; then
        echo "vendored_archive: $fl: compile failed, see $d/warn.log" >&2
        rc=1
        continue
    fi
    mapfile -t o < <(objs "$d" kismet)
    $cc $STD $f $DEFS $INC -I"$C" -c "$C/rtl433_core.c" -o "$d/zz-core.o" || rc=1
    $cc $STD $f $DEFS $INC -I"$C" -c "$C/rtl433_sdr.c" -o "$d/zz-sdr.o" || rc=1
    $cc ${STD/-w/} $f -Wall -Wextra $DEFS $INC -c "$C/rtl433_stubs.c" -o "$d/zz-stubs.o" || rc=1
    o+=("$d/zz-core.o" "$d/zz-sdr.o" "$d/zz-stubs.o")
    # Built under a new name and moved, as ar only adds to an existing archive
    t=$(mktemp -u "$d/lib.XXXXXX.a")
    ar rcs "$t" "${o[@]}" && mv -f "$t" "$d/librtl433v.a" || rc=1
    echo "vendored_archive: $fl: ${#o[@]} objects"
done
exit $rc
