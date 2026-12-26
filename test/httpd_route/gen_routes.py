#!/usr/bin/env python3
# Lists every web route the server registers, for route_test and route_fuzz.  Reads the
# register_route / register_unauth_route / register_websocket_route calls in the tree and
# writes routes.inc: one {kind, route, has_ext, "ext|ext"} line per route.  Routes built at
# run time are listed in COMPUTED below with the values they take (or sample values, for
# names that come from the config); an unknown one fails, so a new one gets added here.
#
# Usage: python3 -I test/httpd_route/gen_routes.py <tree> > test/httpd_route/routes.inc
#        python3 -I test/httpd_route/gen_routes.py <tree> --check   (fails if routes.inc is stale)

import os
import re
import subprocess
import sys

CALLS = ("register_route", "register_unauth_route", "register_websocket_route")

SKIP_FILES = {"kis_net_beast_httpd.cc", "kis_net_beast_httpd.h"}

PHYS = ["802.15.4", "ADSB", "AIS", "ANT", "Bluetooth", "BTLE", "Cellular", "IEEE802.11",
        "IEEE802.3", "MeshCore", "Meshtastic", "METER", "NrfMousejack", "RADIATION", "RFSENSOR",
        "UAV", "Z-Wave"]

UUID = "5fe308bd-0000-0000-0000-00000000c0de"

VIEW_IDS = (["all", "default", "phydot11_accesspoints", "phydot11_karma", "phydot11_its",
             "seenby-" + UUID, "seenby-uuid/" + UUID, "rule-sample_rule"] +
            ["phy-" + p for p in PHYS] + ["phy/" + p for p in PHYS])

FILTER_IDS = ["kismetdb_devices", "kismetdb_packets", "dot11_content"]

GPS_NAMES = ["gpsweb", "my gps", "gps.1"]

# (file, route expression) -> values it takes
COMPUTED = {
    ("alertracker.cc", 'pfx + "/all_alerts"'): ["/alerts/all_alerts", "/alerts/marked/all_alerts"],
    ("alertracker.cc", 'pfx + "/alerts_view"'): ["/alerts/alerts_view", "/alerts/marked/alerts_view"],
    ("alertracker.cc", 'pfx + "/by-id/:alertid/alert"'):
        ["/alerts/by-id/:alertid/alert", "/alerts/marked/by-id/:alertid/alert"],
    ("alertracker.cc", 'pfx + "/last-time/:timestamp/alerts"'):
        ["/alerts/last-time/:timestamp/alerts", "/alerts/marked/last-time/:timestamp/alerts"],
    ("alertracker.cc", 'pfx + "/wrapped/last-time/:timestamp/alerts"'):
        ["/alerts/wrapped/last-time/:timestamp/alerts", "/alerts/marked/wrapped/last-time/:timestamp/alerts"],
    ("class_filter.cc", "url"): ["/filters/class/%s/filter" % f for f in FILTER_IDS],
    ("class_filter.cc", "posturl"): ["/filters/class/%s/set_default" % f for f in FILTER_IDS],
    ("class_filter.cc", "seturl"): ["/filters/class/%s/:phyname/set_filter" % f for f in FILTER_IDS],
    ("class_filter.cc", "remurl"): ["/filters/class/%s/:phyname/remove_filter" % f for f in FILTER_IDS],
    ("packet_filter.cc", "url"): ["/filters/packet/%s/filter" % f for f in FILTER_IDS],
    ("packet_filter.cc", "posturl"): ["/filters/packet/%s/set_default" % f for f in FILTER_IDS],
    ("packet_filter.cc", "seturl"): ["/filters/packet/%s/:phyname/:block/set_filter" % f for f in FILTER_IDS],
    ("packet_filter.cc", "remurl"): ["/filters/packet/%s/:phyname/:block/remove_filter" % f for f in FILTER_IDS],
    ("eventbus.cc", 'marked ? "/eventbus/marked/events" : "/eventbus/events"'):
        ["/eventbus/marked/events", "/eventbus/events"],
    ("messagebus_restclient.cc", 'pfx + "/last-time/:timestamp/messages"'):
        ["/messagebus/last-time/:timestamp/messages", "/messagebus/marked/last-time/:timestamp/messages"],
    ("messagebus_restclient.cc", 'pfx + "/all_messages"'):
        ["/messagebus/all_messages", "/messagebus/marked/all_messages"],
    ("datasource_scan.cc", "endpoint_uri"): ["/phy/phybluetooth/scan/scan_report", "/phy/phy80211/scan/scan_report"],
    ("devicetracker_view.cc", "uri#devices"): ["/devices/views/%s/devices" % v for v in VIEW_IDS],
    ("devicetracker_view.cc", "uri#last-time"):
        ["/devices/views/%s/last-time/:timestamp/devices" % v for v in VIEW_IDS],
    ("devicetracker_view.cc", "uri#modified-since"):
        ["/devices/views/%s/modified-since/:timestamp/devices" % v for v in VIEW_IDS],
    ("devicetracker_view.cc", "uri#monitor"): ["/devices/views/%s/monitor" % v for v in VIEW_IDS],
    ("gpsmeta.cc", "update_rte"): ["/gps/meta/%s/update" % g for g in GPS_NAMES],
    ("phy_adsb.cc", "uri"): ["/phy/ADSB/by-uuid/%s/proxy" % UUID],
    ("phy_ais.cc", "uri"): ["/phy/AIS/raw", "/datasource/by-uuid/:uuid/ais_raw"],
    ("phy_btle.cc", "uri"): ["/phy/btle/related-of/:key/devices", "/phy/btle/similar-of/:key/devices"],
}

# devicetracker_view.cc reuses one variable for four routes; told apart by order
VIEW_ORDER = ["uri#devices", "uri#last-time", "uri#modified-since", "uri#monitor"]


def strip_comments(text):
    out = []
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            i = n if j < 0 else j + 2
        elif c in "\"'":
            j = i + 1
            while j < n and text[j] != c:
                j += 2 if text[j] == "\\" else 1
            out.append(text[i:j + 1])
            i = j + 1
        else:
            out.append(c)
            i += 1
    return "".join(out)


def call_args(text, start):
    """Top-level arguments of the call whose '(' is at start, and the end position."""
    depth, i, args, cur = 0, start, [], []
    pairs = {"(": ")", "{": "}", "[": "]"}
    stack = []
    while i < len(text):
        c = text[i]
        if c in "\"'":
            j = i + 1
            while text[j] != c:
                j += 2 if text[j] == "\\" else 1
            cur.append(text[i:j + 1])
            i = j + 1
            continue
        if c in pairs:
            stack.append(pairs[c])
            if len(stack) > 1:
                cur.append(c)
        elif stack and c == stack[-1]:
            stack.pop()
            if not stack:
                args.append("".join(cur).strip())
                return args, i
            cur.append(c)
        elif c == "," and len(stack) == 1:
            args.append("".join(cur).strip())
            cur = []
        else:
            cur.append(c)
        i += 1
    raise ValueError("unterminated call")


STRLIT = re.compile(r'^"((?:[^"\\]|\\.)*)"$')


def literal(arg):
    m = STRLIT.match(arg)
    return None if m is None else bytes(m.group(1), "utf-8").decode("unicode_escape")


def ext_list(arg):
    if not arg.startswith("{"):
        return None
    body = arg[1:-1].strip()
    if body == "":
        return []
    vals = [literal(a.strip()) for a in body.split(",")]
    if any(v is None for v in vals):
        raise ValueError("extension list is not literal: " + arg)
    return vals


def routes_in(path, rel):
    text = strip_comments(open(path, encoding="utf-8", errors="replace").read())
    base = os.path.basename(rel)
    view_n = 0
    for m in re.finditer(r"\b(" + "|".join(CALLS) + r")\s*\(", text):
        # Declarations and definitions aren't calls
        before = text[max(0, m.start() - 40):m.start()]
        if re.search(r"(void|::)\s*$", before):
            continue
        args, _ = call_args(text, m.end() - 1)
        # The server's own forwarding overloads pass a variable; its literal routes count
        if base in SKIP_FILES and literal(args[0]) is None:
            continue
        kind = {"register_route": "route", "register_unauth_route": "unauth",
                "register_websocket_route": "websocket"}[m.group(1)]

        if kind == "websocket":
            exts = ext_list(args[2])
            if exts is None:
                raise ValueError("%s: websocket route without an extension list" % rel)
        elif kind == "unauth":
            exts = ext_list(args[2]) if len(args) == 4 else None
        else:
            exts = ext_list(args[3]) if len(args) >= 5 else None

        lit = literal(args[0])
        if lit is not None:
            values = [lit]
        else:
            key = args[0]
            if base == "devicetracker_view.cc" and key == "uri":
                key = VIEW_ORDER[view_n]
                view_n += 1
            if (base, key) not in COMPUTED:
                raise ValueError("%s: route %s is computed; add it to COMPUTED" % (rel, args[0]))
            values = COMPUTED[(base, key)]

        for v in values:
            yield kind, v, exts


def c_str(s):
    return '"' + "".join(c if c.isprintable() and c not in '"\\' else "\\x%02x" % ord(c) for c in s) + '"'


def generate(tree):
    files = subprocess.run(["git", "-C", tree, "ls-files", "*.cc", "*.h"], check=True,
                           capture_output=True, text=True).stdout.split()
    lines = []
    seen = set()
    for rel in sorted(files):
        if rel.startswith("test/"):
            continue
        for kind, route, exts in routes_in(os.path.join(tree, rel), rel):
            key = (kind, route, None if exts is None else tuple(exts))
            if key in seen:
                continue
            seen.add(key)
            lines.append("    {route_kind::%s, %s, %s, %s}," % (
                kind, c_str(route), "true" if exts is not None else "false",
                c_str("|".join(exts or []))))
    head = ["// Generated by test/httpd_route/gen_routes.py from the tree's route registrations;",
            "// regenerate after adding a route.  kind, route, has extensions, extensions ('|')"]
    return "\n".join(head + lines) + "\n"


def main():
    tree = sys.argv[1]
    out = generate(tree)
    if len(sys.argv) > 2 and sys.argv[2] == "--check":
        cur = open(os.path.join(tree, "test/httpd_route/routes.inc"), encoding="utf-8").read()
        if cur != out:
            sys.stderr.write("routes.inc is stale; regenerate it with gen_routes.py\n")
            return 1
        print("routes.inc: %d routes, current" % (out.count("\n") - 2))
        return 0
    sys.stdout.write(out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
