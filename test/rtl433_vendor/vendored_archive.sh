#!/bin/bash
# Build the vendored rtl_433 set (rtl_433/src minus the unbuilt files, rtl433_core.c and
# rtl433_stubs.c) as OUT/<flavor>/librtl433v.a with the compiler and sanitizer flags of
# tools/unit.sh's flavors, so the tests in this directory link it instrumented.  "oracle"
# builds the upstream rtl_433 binary from the same tree as OUT/rtl_433_up, for comparing
# output byte for byte.  Run where gcc-12, clang-15, librtlsdr and libusb headers exist (the
# kismet-audit-tools image):
#
#   test/rtl433_vendor/vendored_archive.sh <kismet tree> <out dir> normal|asan|ubsan|msan|tsan|fuzz|oracle...
#
# then pass --libs "<out dir>/<flavor>/librtl433v.a -lrtlsdr -lusb-1.0" to unit.sh.
set -u
[ $# -ge 3 ] || { sed -n '2,12p' "$0" >&2; exit 2; }
T=$1
OUT=$2
shift 2
C=$T/capture_sdr_rtl433_v2
V=$C/rtl_433
DEFS="-DNDEBUG -DRTLSDR -DLIBUSB1 -DGIT_VERSION=25.12"
INC="-I$V/include -I/usr/include/libusb-1.0"
EXCL="rtl_433.c mongoose.c http_server.c output_mqtt.c output_influx.c output_rtltcp.c output_udp.c write_sigrok.c"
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

# dir cc flags set
build() {
    mkdir -p "$1"
    : > "$1/warn.log"
    srcs "$4" | while read -r f; do
        printf '%s\0%s\0' "$f" "$1/$(basename "$(dirname "$f")")-$(basename "$f" .c).o"
    done | xargs -0 -n 2 -P "$JOBS" sh -c '"$0" -std=gnu99 '"$3"' -pthread '"$DEFS $INC"' -c "$1" -o "$2" 2>>"'"$1"'/warn.log" || echo "FAIL $1"' "$2"
}

for fl in "$@"; do
    case $fl in
        oracle)
            build "$OUT/oracle" gcc-12 "-O2 -w" all
            gcc-12 -o "$OUT/rtl_433_up" "$OUT"/oracle/*.o $LIBS || rc=1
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
    build "$d" "$cc" "$f -w -Dexit=kis_rtl433_exit" kismet
    $cc -std=gnu99 $f -w -pthread $DEFS -Dexit=kis_rtl433_exit $INC -I"$C" -c "$C/rtl433_core.c" -o "$d/zz-core.o" || rc=1
    $cc -std=gnu99 $f -Wall -Wextra -pthread $DEFS -Dexit=kis_rtl433_exit $INC -c "$C/rtl433_stubs.c" -o "$d/zz-stubs.o" || rc=1
    # Built under a new name and moved, as ar only adds to an existing archive
    t=$(mktemp -u "$d/lib.XXXXXX.a")
    ar rcs "$t" "$d"/*.o && mv -f "$t" "$d/librtl433v.a" || rc=1
    echo "vendored_archive: $fl: $(ls "$d"/*.o | wc -l) objects"
done
exit $rc
