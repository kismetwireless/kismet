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

# Code built against kcompat's kernel headers takes configure's CFLAGS and CPPFLAGS (optimization,
# hardening, sanitizers) but none of their include paths, and the -O level configure chose.
conf=$(cd "$K" && echo '@CFLAGS@ @CPPFLAGS@' | ./config.status -q --file=-:-)
usbinc=$(cd "$K" && echo '@LIBUSBCFLAGS@' | ./config.status -q --file=-:-)

kc_want=""
kc_olevel=""
for tok in $conf; do
    case "$tok" in
        -D|-U|-mllvm) ;;
        -O*) kc_want="$kc_want $tok"; kc_olevel=$tok ;;
        -g*|-f*|-m*|-W*|-D*|-U*|-pipe|--param=*) kc_want="$kc_want $tok" ;;
    esac
done
kc_kernel="-fno-strict-aliasing -fno-strict-overflow -fno-delete-null-pointer-checks"
wno=$(cd "$K" && echo '@USBWIFI_WNOCFLAGS@' | ./config.status -q --file=-:-)

print_var() {
    make -s --no-print-directory -C "$K/$1" --eval "kis-print-kc: ; @echo \$($2)" kis-print-kc 2>/dev/null
}

# The kernel-idiom -Wno-* flags come after every configure flag, so a user -Wextra can't undo them
check_wno_order() {
    local dir=$1 var=$2 line tok i=0 last_conf=0 first_wno=0
    line=$(print_var "$dir" "$var")
    if [ -z "$wno" ]; then
        echo "SKIP: $dir $var order check, configure found no USBWIFI_WNOCFLAGS"
        return
    fi
    for tok in $line; do
        i=$((i + 1))
        case " $wno " in
            *" $tok "*) [ $first_wno -eq 0 ] && first_wno=$i; continue ;;
        esac
        case " $kc_want " in
            *" $tok "*) last_conf=$i ;;
        esac
    done
    if [ $first_wno -eq 0 ] || [ $first_wno -lt $last_conf ]; then
        echo "FAIL: $dir $var -Wno-* flags ($first_wno) don't follow the configure flags ($last_conf)"
        fail=1
    fi
}

check_kc() {
    local dir=$1 var=$2 line tok olevel=""
    line=$(print_var "$dir" "$var")
    if [ -z "$line" ]; then
        echo "FAIL: no $var from $dir"
        fail=1
        return
    fi
    for tok in $kc_want $kc_kernel; do
        case " $line " in
            *" $tok "*) ;;
            *) echo "FAIL: $dir $var missing configure flag '$tok'"; fail=1 ;;
        esac
    done
    for tok in $line; do
        case "$tok" in
            -O*) olevel=$tok ;;
        esac
    done
    if [ "$olevel" != "$kc_olevel" ]; then
        echo "FAIL: $dir $var optimization '$olevel', configure chose '$kc_olevel'"
        fail=1
    fi
    for tok in $conf; do
        case "$tok" in
            -I*|-isystem*|-iquote*|-idirafter*|-include*|-imacros*) ;;
            *) continue ;;
        esac
        case " $usbinc " in
            *" $tok "*) continue ;;
        esac
        case " $line " in
            *" $tok "*) echo "FAIL: $dir $var has configure include flag '$tok'"; fail=1 ;;
        esac
    done
    for tok in $line; do
        case "$tok" in
            -I.|-I..|-I./|-I../) echo "FAIL: $dir $var has Kismet include path '$tok'"; fail=1 ;;
            -D|-U|--param|-mllvm) echo "FAIL: $dir $var has '$tok' without its argument"; fail=1 ;;
        esac
    done
}

check_kc capture_userspace_usb_wifi KC_CFLAGS
check_kc capture_morse_mm8108_usb_halow GLUE_CFLAGS
# Their links too: with -flto the code is generated there
check_kc capture_userspace_usb_wifi KC_LDFLAGS
check_kc capture_morse_mm8108_usb_halow KC_LDFLAGS
ld_want=$(cd "$K" && echo '@LDFLAGS@' | ./config.status -q --file=-:-)
for dir in capture_userspace_usb_wifi capture_morse_mm8108_usb_halow; do
    line=$(print_var "$dir" KC_LDFLAGS)
    for tok in $ld_want; do
        case " $line " in
            *" $tok "*) ;;
            *) echo "FAIL: $dir KC_LDFLAGS missing configure LDFLAGS '$tok'"; fail=1 ;;
        esac
    done
done
check_wno_order capture_userspace_usb_wifi OWN_CFLAGS
check_wno_order capture_morse_mm8108_usb_halow GLUE_CFLAGS

[ $fail -eq 0 ] && echo "PASS: configure CFLAGS ($want) reach C compiles; kcompat code and its links get ($kc_want) without include paths"
exit $fail
