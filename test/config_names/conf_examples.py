#!/usr/bin/env python3
# The commented-out option examples ("# key=value") of an older conf/ must all still be in the
# current conf/ once the old option names are renamed, unchanged and in the same order, so
# examples that are only documentation can't drift in a rename.  New examples may be added
# between them, but an added example must use a current option name.  Options not in the name
# table (per-source options, sub-options) must stay as they were.  Examples under a group root
# (kismet.source.<label>) are skipped.
#
# Usage: conf_examples.py <old conf dir> <new conf dir> <config_names.h>

import os
import re
import sys

row_re = re.compile(r'^\s*\{"([a-z0-9_]+)", "([a-z0-9_.]+)", (single|multi|directive)(, false)?\},\s*$')
root_re = re.compile(r'^\s*\{"([a-z0-9_.]+)", (true|false), (true|false), \{("[a-z0-9_]+"(, "[a-z0-9_]+")*)?\}\},\s*$')
example_re = re.compile(r'^(\s*#+\s*)([A-Za-z0-9_.]+)(\s*\+?=)(.*)$')


def load_table(path):
    names = {}
    rows = 0
    in_table = False

    with open(path, encoding='utf-8') as fh:
        for line in fh:
            if 'aliases = std::to_array<config_name_alias>' in line:
                in_table = True
                continue
            if in_table and line.strip().startswith('});'):
                break
            if in_table and line.strip().startswith('{"'):
                rows += 1
                m = row_re.match(line)
                if m is None:
                    sys.exit(f'conf_examples: can\'t read table row: {line.strip()}')
                names[m.group(1)] = m.group(2)

    if rows == 0 or rows != len(names):
        sys.exit(f'conf_examples: read {len(names)} names from {rows} table rows')

    return names


def load_group_roots(path):
    roots = []
    in_roots = False

    with open(path, encoding='utf-8') as fh:
        for line in fh:
            if 'config_group_roots = std::to_array<config_group_root>' in line:
                in_roots = True
                continue
            if in_roots and line.strip().startswith('});'):
                break
            if in_roots:
                m = root_re.match(line)
                if m is None:
                    sys.exit(f'conf_examples: can\'t read group root: {line.strip()}')
                roots.append(m.group(1))

    if not roots:
        sys.exit('conf_examples: no group roots in the header')

    return roots


def examples(path, names, roots):
    r = []

    with open(path, encoding='utf-8') as fh:
        for n, line in enumerate(fh, 1):
            m = example_re.match(line.rstrip('\n'))
            if m is None:
                continue
            key = m.group(2)
            # Tree group examples (kismet.source.<label>...) are definition data, not names
            if any(key.lower().startswith(root + '.') for root in roots):
                continue
            if names is not None and key.lower() in names:
                key = names[key.lower()]
            r.append((n, key, m.group(1) + key + m.group(3) + m.group(4)))

    return r


def check_file(f, old, new, current):
    # Old examples in order as a subsequence of the new ones; the earliest match is taken, which
    # finds one whenever any exists
    failed = False
    matched = set()
    ni = 0

    for on, _, ol in old:
        while ni < len(new) and new[ni][2] != ol:
            ni += 1
        if ni == len(new):
            print(f'FAIL {f}: old line {on} renamed is\n    {ol}\n  and isn\'t in the new file after the '
                  f'examples before it')
            return True
        matched.add(ni)
        ni += 1

    for i, (nn, key, nl) in enumerate(new):
        if i not in matched and key.lower() not in current:
            print(f'FAIL {f}: new line {nn} is an added example with no current option name\n    {nl}')
            failed = True

    return failed


def main():
    if len(sys.argv) != 4:
        sys.exit('usage: conf_examples.py <old conf dir> <new conf dir> <config_names.h>')

    old_dir, new_dir, header = sys.argv[1:]
    names = load_table(header)
    current = set(names.values())
    roots = load_group_roots(header)

    old_files = sorted(f for f in os.listdir(old_dir) if f.endswith('.conf'))
    new_files = sorted(f for f in os.listdir(new_dir) if f.endswith('.conf'))

    failed = False
    count = 0
    added = 0

    if old_files != new_files:
        print(f'FAIL conf files differ: {sorted(set(old_files) ^ set(new_files))}')
        failed = True

    for f in old_files:
        if f not in new_files:
            continue

        old = examples(os.path.join(old_dir, f), names, roots)
        new = examples(os.path.join(new_dir, f), None, roots)
        count += len(old)
        added += max(0, len(new) - len(old))

        if check_file(f, old, new, current):
            failed = True

    if failed:
        return 1

    print(f'conf_examples: {count} examples in {len(old_files)} files kept, {added} added')
    return 0


if __name__ == '__main__':
    sys.exit(main())
