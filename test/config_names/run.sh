#!/bin/sh
# Builds and runs the config_names tests of config_file: names_test (the name table),
# lint_test (every option name the source reads is in it), config_test, include_test and
# golden_test (golden.sh: the conf/ files from before the option rename against this tree's,
# then this tree's conf/ files against a CRLF copy of them, which must load the same).
#
# Usage: test/config_names/run.sh [tree]
# NO_BUILD=1 skips the make step, for binaries built elsewhere (kbuild).  Needs make, git,
# python3 and awk; temp files go under $TMPDIR (/tmp by default).

HERE=$(cd "$(dirname "$0")" && pwd)
K=$(cd "${1:-$HERE/../..}" && pwd) || exit 1
T=$K/test/config_names
BINS="names_test lint_test config_test include_test golden_test"

if [ -z "$NO_BUILD" ]; then
    targets=""
    for b in $BINS; do
        targets="$targets test/config_names/$b"
    done
    make -C "$K" $targets || { echo "FAIL make$targets"; exit 1; }
fi

for b in $BINS; do
    [ -x "$T/$b" ] || { echo "FAIL $T/$b not built"; exit 1; }
done

WORK=$(mktemp -d "${TMPDIR:-/tmp}/kis_config_run.XXXXXX") || { echo "FAIL mktemp"; exit 1; }
trap 'rm -rf "$WORK"' EXIT

rc=0

"$T/names_test" "$T/legacy.txt" || { echo "FAIL names_test"; rc=1; }
"$T/lint_test" "$K" || { echo "FAIL lint_test"; rc=1; }
"$T/config_test" "$T/legacy.txt" || { echo "FAIL config_test"; rc=1; }
"$T/include_test" || { echo "FAIL include_test"; rc=1; }

if "$T/golden.sh" "" "$WORK/golden" && "$T/golden_test" "$WORK/golden/old" "$WORK/golden/new"; then
    :
else
    echo "FAIL golden_test"
    rc=1
fi

# The tracked conf files only, as golden.sh takes them; a local kismet_site.conf isn't one
confs=$(git -C "$K" ls-files 'conf/*.conf')
copied=1

if [ -z "$confs" ]; then
    echo "FAIL no conf/*.conf files from git ls-files in $K"
    copied=0
elif ! mkdir "$WORK/lf" "$WORK/crlf"; then
    echo "FAIL mkdir $WORK/lf $WORK/crlf"
    copied=0
else
    for f in $confs; do
        n=$(basename "$f")
        if ! cp "$K/$f" "$WORK/lf/$n" || ! awk '{ printf "%s\r\n", $0 }' "$K/$f" > "$WORK/crlf/$n"; then
            echo "FAIL copying $f for the CRLF check"
            copied=0
            break
        fi
    done
fi

if [ $copied -eq 1 ]; then
    "$T/golden_test" --same "$WORK/lf" "$WORK/crlf" || { echo "FAIL golden_test --same (CRLF)"; rc=1; }
else
    rc=1
fi

[ $rc -eq 0 ] && echo "PASS config_names"
exit $rc
