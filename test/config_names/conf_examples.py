#!/usr/bin/env python3
# The commented-out option examples ("# key=value") of an older conf/ and the current conf/
# must match once the old option names are renamed, line for line and in order, so examples
# that are only documentation can't drift in a rename.  Options not in the name table (per-source
# options, sub-options) must stay as they were.  Examples under a group root (kismet.source.<label>)
# are new and skipped.
#
# Usage: conf_examples.py <old conf dir> <new conf dir> <config_names.h>

import os
import re
import sys

row_re = re.compile(r'^\s*\{"([a-z0-9_]+)", "([a-z0-9_.]+)", (single|multi|directive)(, false)?\},\s*$')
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
            if 'config_group_roots = std::to_array<std::string_view>' in line:
                in_roots = True
                continue
            if in_roots and line.strip().startswith('});'):
                break
            if in_roots:
                m = re.match(r'^\s*"([a-z0-9_.]+)",\s*$', line)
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
            # Tree group examples (kismet.source.<label>...) are new; the old files have none
            if any(key.lower().startswith(root + '.') for root in roots):
                continue
            if names is not None and key.lower() in names:
                key = names[key.lower()]
            r.append((n, m.group(1) + key + m.group(3) + m.group(4)))

    return r


def main():
    if len(sys.argv) != 4:
        sys.exit('usage: conf_examples.py <old conf dir> <new conf dir> <config_names.h>')

    old_dir, new_dir, header = sys.argv[1:]
    names = load_table(header)
    roots = load_group_roots(header)

    old_files = sorted(f for f in os.listdir(old_dir) if f.endswith('.conf'))
    new_files = sorted(f for f in os.listdir(new_dir) if f.endswith('.conf'))

    failed = False
    count = 0

    if old_files != new_files:
        print(f'FAIL conf files differ: {sorted(set(old_files) ^ set(new_files))}')
        failed = True

    for f in old_files:
        if f not in new_files:
            continue

        old = examples(os.path.join(old_dir, f), names, roots)
        new = examples(os.path.join(new_dir, f), None, roots)
        count += len(old)

        if len(old) != len(new):
            print(f'FAIL {f}: {len(old)} examples in the old file, {len(new)} in the new')
            failed = True

        for (on, ol), (nn, nl) in zip(old, new):
            if ol != nl:
                print(f'FAIL {f}: old line {on} renamed is\n    {ol}\n  new line {nn} is\n    {nl}')
                failed = True
                break

    if failed:
        return 1

    print(f'conf_examples: {count} examples in {len(old_files)} files match')
    return 0


if __name__ == '__main__':
    sys.exit(main())
