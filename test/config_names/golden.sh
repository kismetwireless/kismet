#!/bin/bash
# Golden test of the shipped config files: the conf/ files of a git ref from before the option
# rename (b1475f4c4 by default, the last commit with the old names) and the conf/ files in this
# tree load to the same options and values (golden_test), and their commented-out examples
# match once renamed (conf_examples.py).
#
# Usage: test/config_names/golden.sh [ref] [dir]
# With a dir, only fills <dir>/old and <dir>/new and runs conf_examples.py, for running
# golden_test elsewhere (tools/unit.sh) on them.  Needs git and python3.

HERE=$(cd "$(dirname "$0")" && pwd)
K=$(cd "$HERE/../.." && pwd)
REF=${1:-b1475f4c4}

if [ -n "$2" ]; then
    WORK=$2
    mkdir -p "$WORK" || exit 1
else
    WORK=$(mktemp -d) || { echo "FAIL mktemp"; exit 1; }
    trap 'rm -rf "$WORK"' EXIT
fi

[ ! -e "$WORK/old" ] && [ ! -e "$WORK/new" ] || { echo "FAIL $WORK/old or $WORK/new already exists"; exit 1; }
mkdir "$WORK/old" "$WORK/new" || exit 1

old=$(git -C "$K" ls-tree --name-only "$REF" conf/ | grep '\.conf$') || { echo "FAIL no conf files in $REF"; exit 1; }
for f in $old; do
    git -C "$K" show "$REF:$f" > "$WORK/old/$(basename "$f")" || { echo "FAIL git show $REF:$f"; exit 1; }
done

for f in $(git -C "$K" ls-files 'conf/*.conf'); do
    cp "$K/$f" "$WORK/new/" || exit 1
done

python3 -I "$HERE/conf_examples.py" "$WORK/old" "$WORK/new" "$K/config_names.h" || exit 1

[ -n "$2" ] && exit 0

[ -x "$HERE/golden_test" ] || { echo "FAIL $HERE/golden_test not built (make test/config_names/golden_test)"; exit 1; }
"$HERE/golden_test" "$WORK/old" "$WORK/new"
