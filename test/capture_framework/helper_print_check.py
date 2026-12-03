#!/usr/bin/env python3
# Capture helpers print device, tool and source text to the terminal only escaped.
#
#   python3 -I test/capture_framework/helper_print_check.py [TREE]
#
# Scans the capture helper sources (not the framework, which verbose_escape_test
# covers, nor vendored driver code, tests or selftest blocks) for:
#   - printf-family prints to stderr/stdout whose %s arguments aren't constant text,
#     strerror() and the like, unless listed in REVIEWED below as internal text;
#   - messages built for Kismet whose text ends in a newline, which the server and
#     the framework's verbose print show as \x0a;
#   - the usbwifi driver log callback installed after the drivers start logging.
# Exits 1 on any finding.

import os
import re
import sys

tree = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")

SKIP_DIRS = {"userspace-wifi", "libwifiuserspace", "mpack"}

# Standalone developer tools, not helpers
SKIP_FILES = {
    "capture_cell_at/cellat_serial_probe.c",
    "capture_cell_diag/celldiag_probe.c",
    "capture_cell_diag/celldiag_replay_ndjson.c",
    "capture_sdr_rtlais/ais_rtl_test.c",
}

# Prints whose text is the helper's own (kernel node names, validated specs, uids)
REVIEWED = {
    ("capture_cell_diag/capture_cell_diag.c",
     'fprintf(stderr, "celldiag: not listing the non-USB modem(s) at %s...: " "%s\\n", ports[0], why)'),
    ("capture_cell_diag/cell_usbport.c",
     'fprintf(stderr, "cell usb port %s: reader is behind, dropped %llu bytes " "so far\\n", b->spec, b->dropped)'),
    ("capture_cell_diag/cell_usbport.c",
     'fprintf(stderr, "cell usb port %s: %s\\n", b->spec, b->reason[0] ? b->reason : "stopped")'),
    ("capture_cell_diag/cell_usbport.c",
     'fprintf(stderr, "cell usb port %s: %s\\n", spec, err)'),
    ("capture_wired/capture_wired.c",
     'fprintf(stderr, "FATAL: kismet_cap_wired %s\\n", local_wired.priv.why)'),
    ("capture_openbsd_wifi/capture_openbsd_wifi.c",
     'fprintf(stderr, "CAPTURE_OPENBSD_WIFI list_callback SIOCGIFGMEMB failed: %s\\n", ifgr.ifgr_name)'),
}

# usbwifi_modeswitch prints only its own table entries and libusb port numbers
REVIEWED_FILES = {"capture_userspace_usb_wifi/usbwifi_modeswitch.c"}

SAFE_ARG = re.compile(
    r'^(?:"(?:[^"\\]|\\.)*"(?:\s*"(?:[^"\\]|\\.)*")*'
    r'|(?:strerror|libusb_strerror|libusb_error_name|pcap_strerror)\s*\(.*\)'
    r'|argv\[0\]|__func__|__FILE__|MS_NAME'
    r'|[^?]*\?\s*"(?:[^"\\]|\\.)*"\s*:\s*"(?:[^"\\]|\\.)*")$', re.S)

PRINT = re.compile(r'\b(?:fprintf\s*\(\s*(?:stderr|stdout)\s*,|printf\s*\(|fputs\s*\(|puts\s*\()')
MSGBUF = re.compile(r'\b(?:snprintf|vsnprintf)\s*\(\s*(?:msg|errstr|errbuf|err|error|warn|warning|note)\s*,'
                    r'|\bcf_send_(?:message|warning|error)\s*\(')
CONV = re.compile(r'%[-+ #0]*(\*|\d+)?(?:\.(\*|\d+))?(hh|h|ll|l|z|j|t|L)?([diouxXeEfgGcspn%])')


def strip_comments(src):
    def blank(m):
        return re.sub(r'[^\n]', ' ', m.group(0))
    src = re.sub(r'/\*.*?\*/', blank, src, flags=re.S)
    return re.sub(r'//[^\n]*', blank, src)


def selftest_lines(src):
    """Line numbers inside #if blocks that only selftest or dump builds compile"""
    skip = set()
    stack = []
    for n, line in enumerate(src.split("\n"), 1):
        s = line.strip()
        if s.startswith("#if"):
            stack.append(bool(re.search(r'SELFTEST|_DUMP\b', s)))
        elif s.startswith("#el") and stack:
            stack[-1] = False
        elif s.startswith("#endif") and stack:
            stack.pop()
        if any(stack):
            skip.add(n)
    return skip


def call_args(src, open_paren):
    """Top-level arguments of the call whose '(' is at open_paren, and its end"""
    args, depth, cur, i = [], 0, "", open_paren
    while i < len(src):
        c = src[i]
        if c == '"' or c == "'":
            j = i + 1
            while j < len(src) and src[j] != c:
                j += 2 if src[j] == "\\" else 1
            cur += src[i:j + 1]
            i = j + 1
            continue
        if c in "([{":
            depth += 1
            if depth == 1:
                i += 1
                continue
        elif c in ")]}":
            depth -= 1
            if depth == 0:
                args.append(cur.strip())
                return args, i
        elif c == "," and depth == 1:
            args.append(cur.strip())
            cur = ""
            i += 1
            continue
        cur += c
        i += 1
    return args, i


def literal(arg):
    parts = re.findall(r'"((?:[^"\\]|\\.)*)"', arg)
    if not parts or re.sub(r'"(?:[^"\\]|\\.)*"|\s', "", arg):
        return None
    return "".join(parts)


def norm(text):
    return re.sub(r'\s+', " ", text).replace("( ", "(").strip()


findings = []
nfiles = nprints = 0

paths = []
for top in sorted(os.listdir(tree)):
    full = os.path.join(tree, top)
    if top.startswith("capture_") and os.path.isdir(full):
        for root, dirs, files in os.walk(full):
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
            for f in sorted(files):
                if f.endswith((".c", ".h", ".m", ".cc")) and not f.startswith("test_"):
                    paths.append(os.path.relpath(os.path.join(root, f), tree))
    elif top in ("capture_pcapfile.c", "capture_kismetdb.c"):
        paths.append(top)

for rel in paths:
    if rel in SKIP_FILES:
        continue
    with open(os.path.join(tree, rel), encoding="utf-8", errors="replace") as fh:
        src = strip_comments(fh.read())
    skip = selftest_lines(src)
    nfiles += 1

    for m in PRINT.finditer(src):
        line = src.count("\n", 0, m.start()) + 1
        if line in skip or rel in REVIEWED_FILES:
            continue
        args, end = call_args(src, src.index("(", m.start()))
        call = norm(src[m.start():end + 1])
        if m.group(0).startswith("fprintf"):
            args = args[1:]
        if not args:
            continue
        nprints += 1
        if (rel, call) in REVIEWED:
            continue
        if "puts" in m.group(0):
            if literal(args[0]) is None:
                findings.append(f"{rel}:{line}: raw print of non-constant text: {call}")
            continue
        fmt = literal(args[0])
        if fmt is None:
            findings.append(f"{rel}:{line}: non-literal format: {call}")
            continue
        ai = 1
        for c in CONV.finditer(fmt):
            if c.group(4) == "%":
                continue
            ai += (c.group(1) == "*") + (c.group(2) == "*")
            if c.group(4) == "s" and ai < len(args) and not SAFE_ARG.match(args[ai]):
                findings.append(f"{rel}:{line}: raw %s of {args[ai]}: {call}")
                break
            ai += 1

    for m in MSGBUF.finditer(src):
        line = src.count("\n", 0, m.start()) + 1
        if line in skip:
            continue
        args, end = call_args(src, src.index("(", m.start()))
        for a in args:
            lit = literal(a)
            if lit is not None and lit.endswith("\\n"):
                findings.append(f"{rel}:{line}: message ends in a newline: {norm(src[m.start():end + 1])}")
                break

# The driver log callback is set before uwifi_init, whose USB start can log
for rel, fn in (("capture_userspace_usb_wifi/common/uwifi_kismet.c", "uwifi_kis_init"),
                ("capture_morse_mm8108_usb_halow/mm8108_kismet.c", "mm_kis_init")):
    kis = os.path.join(tree, rel)
    if not os.path.exists(kis):
        continue
    with open(kis, encoding="utf-8") as fh:
        body = strip_comments(fh.read())
    f = body.find(f"int {fn}(")
    cb = body.find("uwifi_set_log_cb(", f)
    init = body.find("uwifi_init(", f)
    if f < 0 or cb < 0 or init < 0 or cb > init:
        findings.append(f"{rel}: {fn} must set the log callback before uwifi_init, or early driver "
                        "messages go to stderr raw")

for f in findings:
    print(f)
print(f"helper_print_check: {nfiles} files, {nprints} prints checked, {len(findings)} finding(s)")
sys.exit(1 if findings else 0)
